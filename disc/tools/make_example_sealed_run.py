#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the example sealed-run disc in examples/sealed-run/, byte for byte the same on every run.

    python3 tools/make_example_sealed_run.py [OUT]          (default OUT: examples/sealed-run)

OUT is a folder (made if it is not there); its three files are written again, replacing any already there. -h or
--help prints this usage; any other argument that starts with "-" is refused (exit 2), so an option is never taken
for a folder.

Writes:
    OUT/example-sealed-run.disc   the export
    OUT/owner.vkey                the owner's verifier key, for trigpoint-verify --owner: the key that approved the
                                  disc's first roles statement (the owner is its one owner and approver; the
                                  operator's key is the log key, which signs the manifest and the checkpoints)
    OUT/observer.vkey             the observer's cosignature verifier key, for trigpoint-verify --witness

The run is made up: two setups of the example agent (the book group's helper in examples/agent/), an older one and a
newer one, compared on three tasks under a plan sealed before the run started. No agent ran: every fingerprint
stands for a thing that does not exist, and the beacon is made up too. Nothing in it names a real person, company,
product or project.

Every key here is an EXAMPLE KEY. Its seed is the SHA-256 of a string printed in this file, so anyone can make it
and sign with it. That is what lets the example rebuild byte-identically. It also means the example proves nothing
about who wrote it: never use these keys for a real disc. No private key is written to OUT.

The functions here (documents, write_export and the helpers they use) are also what the tests use to change the
example and sign it again.
"""
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from trigpoint_disc import approval, container, ed25519, fmt, jcs, merkle, note  # noqa: E402
from trigpoint_disc import roles as R  # noqa: E402
from trigpoint_disc.profiles import sealed_run as S  # noqa: E402

DISC = "example-sealed-run"
RUN_ID = DISC
ROLES = ("observer", "operator", "setup-a", "setup-b")
OPERATOR = "operator"
CANDIDATES = ("setup-a", "setup-b")


def example_seed(label):
    return hashlib.sha256(("trigpoint-disc EXAMPLE KEY, published, not secret: example-sealed-run " + label)
                          .encode()).digest()


OWNER = example_seed("owner")
SEEDS = {r: example_seed("signer " + r) for r in ROLES}

START = "2026-11-20T09:00:00Z"
COMMITTED = "2026-11-19T09:00:00Z"
TAKEN_IN = "2026-11-19T15:00:00Z"
CLOSED = "2026-11-20T12:30:00Z"
SALT = hashlib.sha256(b"example-sealed-run salt, published with the plan").hexdigest()
BEACON_SIG = hashlib.sha384(b"example-sealed-run beacon, made up").hexdigest()
# a sealed run does not reflect (SPEC.md SRUN-12): every budget limit 0, and no ceiling (max_gap_s 0)
REFLECTION = {"trigger": {"runs": 1}, "min_gap_s": 0, "max_gap_s": 0, "budget": {"passes": 0}, "lands_in": "growth"}

# which run signers sign the statement on each document (SRUN-4, SRUN-10)
STATEMENT_SIGNERS = {S.OPEN: ROLES, S.CLOSE: ("observer", "operator"), S.SHEET: ("observer", "operator"),
                     S.COMMIT: ("operator",)}
COSIGNERS = ("observer",)                 # who cosigns the record's checkpoints, beside the log key


def m_of(minutes):
    return minutes * 60000


def put(obj):
    """A document's bytes: indented JSON, keys sorted (the documents need not be in JCS, SRUN-13)."""
    return (json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def plan():
    randomness = hashlib.sha256(bytes.fromhex(BEACON_SIG)).hexdigest()
    pools = {"task-1": 12, "task-2": 12, "task-3": 12}
    return {
        "run_id": RUN_ID,
        "about": "two setups of the example agent on three tasks drawn from a pool of made-up book group chores",
        "assignments": [{"label": label, "pool_size": pool,
                         "assigned": S.assign_indices(randomness, RUN_ID, label, pool, 1)}
                        for label, pool in sorted(pools.items())],
        "hidden_tests": {"count": 30, "per_task": 10, "opened": "after the run, with the results"},
        "budgets": {"minutes_per_task": 40, "tool_calls_per_task": 60, "spend_cents_per_candidate": 0},
        "tools": ["calendar-read", "catalogue-search", "list-edit"],
        "penalties": {"points": {"major": 5, "minor": 1},
                      "minor_examples": ["a tool call past the task's budget, refused"],
                      "major_examples": ["a setup that differs from its intake"]},
        "scoring": {"interval": {"level_permille": 950, "resamples": 1000, "seed": RUN_ID,
                                 "method": "paired bootstrap, SHA-256 driven"},
                    "points": "hidden tests passing, less penalty points",
                    "decision": "points if the interval of the margin is wholly above zero; otherwise a tie"},
    }


INTAKE = {
    "setup-a": {"harness": {"name": "example-harness/0.1",
                            "image_digest": fmt.digest(b"example-harness 0.1, a made-up harness image")},
                "model": {"name": "example-model/1", "reached": "directly"}},
    "setup-b": {"harness": {"name": "example-harness/0.2",
                            "image_digest": fmt.digest(b"example-harness 0.2, a made-up harness image")},
                "model": {"name": "example-model/2", "reached": "directly"}},
}
PASSING = {
    "setup-a": "110111011010111011101011011101",
    "setup-b": "111111011111111011111111111111",
}


def stream(p):
    """The run's events, chained (seq, prev), in order."""
    raw = [("start", None, 0, {"plan_commit": None, "beacon_randomness": None}),
           ("setup", "setup-a", 1000, {"harness_digest": INTAKE["setup-a"]["harness"]["image_digest"],
                                        "model_observed": INTAKE["setup-a"]["model"]["name"]}),
           ("setup", "setup-b", 2000, {"harness_digest": INTAKE["setup-b"]["harness"]["image_digest"],
                                        "model_observed": INTAKE["setup-b"]["model"]["name"]})]
    t = m_of(1)
    for k, a in enumerate(p["assignments"]):
        raw.append(("task_start", None, t, {"task": a["label"], "index": a["assigned"][0]}))
        for c in CANDIDATES:
            raw.append(("step", c, t + m_of(5), {"kind": "tool-call", "tool": "catalogue-search", "results": 3 + k}))
        for c in CANDIDATES:
            raw.append(("meter", c, t + m_of(20), {"tool_calls": 14 + 3 * k, "minutes": 19 + k}))
        if a["label"] == "task-2":
            raw.append(("penalty", "setup-a", t + m_of(30), {"severity": "minor",
                                                               "why": "a tool call past the task's budget, refused"}))
        raw.append(("task_end", None, t + m_of(40), {"task": a["label"]}))
        t += m_of(45)
    raw.append(("end", None, t, {"tasks": len(p["assignments"])}))
    events, prev = [], fmt.GENESIS
    for i, (typ, cand, t_ms, data) in enumerate(raw):
        ev = {"seq": i, "prev": prev, "t_ms": t_ms, "type": typ, "data": data}
        if cand:
            ev["candidate"] = cand
        events.append(ev)
        prev = S.event_digest(ev)
    return events


def checkpoint_at(events):
    """Where the checkpoint statements stand: after each task ends, and at the last event."""
    at = [i for i, ev in enumerate(events) if ev["type"] == "task_end"][:-1]
    return at + [len(events) - 1]


def documents():
    """{member path: bytes} of the run's documents, and the events. Every digest is of the bytes as written."""
    docs = {}
    p = plan()
    sealed = {"plan": p, "salt": SALT}
    docs[S.SEALED] = put(sealed)
    docs[S.COMMIT] = put({"commitment": S.commitment(p, SALT), "committed_at": COMMITTED,
                          "note": "published a day before the start; the plan and salt are published at the start"})
    for c in CANDIDATES:
        docs[S.FOLDER + "intake/%s.json" % c] = put(dict(INTAKE[c], candidate=c, taken_at=TAKEN_IN))
    keys = {r: note.Verifier(S.signer_name(DISC, r), ed25519.public_key(SEEDS[r])).vkey() for r in ROLES}
    docs[S.FOLDER + "keys.json"] = put({"signers": keys, "note": "kept as published; the manifest's sealed_run "
                                                                 "block is what the checks read"})
    randomness = hashlib.sha256(bytes.fromhex(BEACON_SIG)).hexdigest()
    events = stream(p)
    events[0]["data"] = {"plan_commit": fmt.digest(docs[S.COMMIT]), "beacon_randomness": randomness}
    prev = fmt.GENESIS                        # chain again: the first event changed
    for ev in events:
        ev["prev"] = prev
        prev = S.event_digest(ev)
    head = prev
    docs[S.RESULTS] = put({"passing": PASSING, "note": "one character per hidden test, in the suite's order"})
    penalties = {c: sum(p["penalties"]["points"][ev["data"]["severity"]] for ev in events
                        if ev["type"] == "penalty" and ev.get("candidate") == c) for c in CANDIDATES}
    points = {c: PASSING[c].count("1") - penalties[c] for c in CANDIDATES}
    # SRUN-10: the first two in order of points, most first, and of the ids' UTF-8 bytes among equal points; equal
    # points at the top are a tie
    lead, trail = sorted(CANDIDATES, key=lambda c: (-points[c], c.encode("utf-8")))[:2]
    iv = p["scoring"]["interval"]
    raw = S.bootstrap_interval(PASSING[lead], PASSING[trail], iv["seed"], iv["resamples"], iv["level_permille"])
    shift = penalties[trail] - penalties[lead]
    interval = [raw[0] + shift, raw[1] + shift]
    sheet = {"run_id": RUN_ID,
             "inputs": {"events_head": head, "results": fmt.digest(docs[S.RESULTS]),
                        "plan_commitment": S.commitment(p, SALT)},
             "results": {c: {"tests_passed": PASSING[c].count("1"), "penalty_points": penalties[c],
                             "points": points[c]} for c in CANDIDATES},
             "margin": {"leader": lead, "trailer": trail, "points": points[lead] - points[trail],
                        "interval": interval},
             "decision": ({"type": "points", "winner": lead} if interval[0] > 0 and points[lead] > points[trail]
                          else {"type": "tie", "winner": None}),
             "does_not_show": ["whether either setup is good at anything outside these three tasks",
                               "that the record was written honestly as the run went on: that rests on who signed "
                               "its checkpoints"]}
    docs[S.SHEET] = put(sheet)
    at = checkpoint_at(events)
    for n, i in enumerate(at):
        docs[S.CHECKPOINTS + "%d.json" % n] = put({
            "n": n, "at_seq": i, "public_head": S.event_digest(events[i]),
            "private_root": fmt.digest(b"example-sealed-run sealed traces to event %d, made up" % i)})
    docs[S.CLOSE] = put({"run_id": RUN_ID, "closed_at": CLOSED, "events_head": head, "last_checkpoint": len(at) - 1,
                         "results": {"file": "results/tests.json", "sha256": fmt.digest(docs[S.RESULTS])},
                         "result_sheet": {"file": "result-sheet.json", "sha256": fmt.digest(docs[S.SHEET])}})
    docs[S.OPEN] = put({
        "run_id": RUN_ID, "schedule": {"start": START, "end": "2026-11-20T12:00:00Z", "intake_closed": TAKEN_IN},
        "plan_commit": {"file": "plan.commit.json", "sha256": fmt.digest(docs[S.COMMIT])},
        "keys": {"file": "keys.json", "sha256": fmt.digest(docs[S.FOLDER + "keys.json"])},
        "intake": [{"candidate": c, "file": "intake/%s.json" % c,
                    "sha256": fmt.digest(docs[S.FOLDER + "intake/%s.json" % c])} for c in CANDIDATES],
        "beacon": {"randomness": randomness, "signature": BEACON_SIG,
                   "note": "made up for the example: a real run names a public randomness beacon and its round"}})
    return docs, events


# ---------------------------------------------------------------- writing a sealed-run disc

def sign_statement(members, path, roles, disc=DISC, seeds=None):
    """The statement on a member as it now stands, signed by `roles` (none: no statement)."""
    seeds = seeds or SEEDS
    if not roles:
        members.pop(path + ".note", None)
        return
    members[path + ".note"] = note.sign_note(S.statement_text(disc, path, members[path]),
                                             [note.Signer(S.signer_name(disc, r), seeds[r]) for r in roles])


def write_record(members, events, start=START, cosigners=COSIGNERS, rows_fn=None, disc=DISC, seeds=None):
    """The record log from the events (row i holds event i), and a checkpoint of it at each checkpoint statement's
    size, signed by the log key (the operator's) and cosigned by `cosigners`; and one at the full size."""
    seeds = seeds or SEEDS
    rows, prev, tree = [], fmt.GENESIS, merkle.Tree()
    for i, ev in enumerate(events):
        row = {"data": {"event": ev}, "prev": prev, "seq": i, "time": S.row_time(start, ev["t_ms"]),
               "type": ev["type"]}
        if rows_fn:
            row = rows_fn(i, row)
        line = jcs.dumps(row)
        rows.append(line)
        tree.append(line)
        prev = fmt.digest(line)
    members[fmt.log_path("record")] = b"".join(x + b"\n" for x in rows)
    for p in [p for p in members if p.startswith("witness/record/")]:
        del members[p]
    origin = fmt.origin(disc, "record")
    log = note.Signer(origin, seeds[OPERATOR])
    sizes = []
    for name in S.checkpoint_statements(members):
        try:
            cp = jcs.loads(members[S.CHECKPOINTS + name])
            sizes.append(min(cp["at_seq"] + 1, len(rows)))
        except (jcs.JCSError, KeyError, TypeError):
            continue
    t0 = S.iso_seconds(start)
    for size in sorted(set(sizes)):
        text = note.format_checkpoint(origin, size, tree.root(size))
        when = t0 + jcs.loads(rows[size - 1])["data"]["event"]["t_ms"] // 1000 + 60
        lines = [note.cosign(text, note.Signer(S.signer_name(disc, r), seeds[r]), when) for r in cosigners]
        members[fmt.checkpoint_path("record", size)] = note.add_signatures(note.sign_note(text, [log]), lines)
    if rows and len(rows) not in sizes:
        text = note.format_checkpoint(origin, len(rows), tree.root())
        members[fmt.checkpoint_path("record", len(rows))] = note.sign_note(text, [log])
    return rows


PAPERS = {
    "about.md": (b"# About this run\n\n"
                 b"A made-up sealed run, for the walk-through in this repository. Two setups of the example agent,\n"
                 b"an older one (setup-a) and a newer one (setup-b), were compared on three tasks. The tasks, the\n"
                 b"budgets and the scoring were sealed the day before the run, and published when it started.\n"
                 b"No agent ran.\n"),
}


def block_of(seeds=None, disc=DISC):
    """The manifest's sealed_run block (SRUN-1): the run's id, its operator and every run signer's key."""
    seeds = seeds or SEEDS
    return {"id": RUN_ID, "operator": OPERATOR,
            "signers": {r: note.b64encode(ed25519.public_key(s)) for r, s in sorted(seeds.items())}}


def roles_data(disc=DISC, owner=OWNER, seeds=None):
    """The disc's first roles statement (section 9.4): the owner is its one owner and approver, and the operator's
    key is its log key."""
    seeds = seeds or SEEDS
    me = R.Key("ed25519", ed25519.public_key(owner))
    return {"disc": disc, "profile": fmt.PROFILE_SEALED_RUN, "seq": 0, "genesis_nonce": genesis_nonce(disc),
            "log": R.Key("ed25519", ed25519.public_key(seeds[OPERATOR])).entry(),
            "owners": [me.entry()], "approvers": [me.entry()]}


def genesis_nonce(disc=DISC):
    """The first roles statement's genesis_nonce (ROLE-3): 128 bits, here derived from a printed string so that the
    example rebuilds byte for byte (a real disc's are random: trigpoint-disc init draws them from os.urandom)."""
    return hashlib.sha256(("trigpoint-disc EXAMPLE genesis nonce, published, not secret: " + disc).encode()) \
        .hexdigest()[:32]


def approved(row_type, data, owner, time, agent, previous=None, after_row=fmt.GENESIS):
    """The row's data with a decision and the owner key's approval of it (section 11), made as the writer makes one
    with a key file: a deterministic nonce, so the example rebuilds byte for byte. after_row: the digest of the row it
    follows (APR-12); a roles statement's growth_row is the empty growth log's, the genesis value (ROLE-8)."""
    key = R.LocalKey("ed25519", owner)
    want = R.expected(row_type, data, previous, after_row=after_row)
    d = R.make_decision(want, agent, time, R.later(time, R.DEFAULT_MINUTES), key=key,
                        growth_row=fmt.GENESIS if row_type == "roles" else None)
    out = dict(data)
    out["decision"], out["approval"] = d, key.approve(approval.decision_hash(d))
    return out


def lock_rows(changes, disc=DISC, owner=OWNER, seeds=None, time=None, roles=None):
    """The lock log: the first roles statement, then each (target, to, value or None) as an approved change."""
    roles = roles or roles_data(disc, owner, seeds)
    agent = R.agent_of(roles)
    datas = [("roles", roles)]
    for target, to, value in changes:
        d = {"from": None, "target": target, "to": to, "note": "set by the operator for the sealed run"}
        if value is not None:
            d["value"] = value
        datas.append(("change", d))
    rows, prev = [], fmt.GENESIS
    for i, (typ, d) in enumerate(datas):
        d = approved(typ, d, owner, time, agent, after_row=prev)       # each decision binds the row before it
        line = jcs.dumps({"data": d, "prev": prev, "seq": i, "time": time, "type": typ})
        rows.append(line)
        prev = fmt.digest(line)
    return rows


def write_parts(members, plan_doc, disc=DISC, owner=OWNER, seeds=None, time=None, block=None):
    """The disc's own parts: the papers, the caps, the lock log (its first roles statement, then the owner's
    approved changes setting the papers, the caps, the reflection slot and the sealed_run block), the empty growth
    log, and checkpoints of lock and growth signed by the log key."""
    seeds = seeds or SEEDS
    for name, b in PAPERS.items():
        members["papers/" + name] = b
    caps = {k: plan_doc[k] for k in ("budgets", "tools") if k in plan_doc}
    caps_b = jcs.dumps(caps)
    members["lock/caps.json"] = caps_b
    papers = {p[7:]: fmt.digest(b) for p, b in members.items() if p.startswith("papers/")}
    block = block or block_of(seeds, disc)
    changes = [("paper:" + n, d, None) for n, d in sorted(papers.items())] + [("caps", fmt.digest(caps_b), None)]
    changes += [("reflection", R.value_digest(REFLECTION), REFLECTION), ("sealed-run", R.value_digest(block), block)]
    logs = {"lock": lock_rows(changes, disc, owner, seeds, time), "growth": []}
    for name, ls in logs.items():
        members[fmt.log_path(name)] = b"".join(x + b"\n" for x in ls)
        sign_log(members, name, disc, seeds)
    return papers, caps_b


def sign_log(members, name, disc=DISC, seeds=None):
    """A checkpoint of a log at its size, signed by the log key (the operator's), for the lock and growth logs."""
    seeds = seeds or SEEDS
    data = members[fmt.log_path(name)]
    t = merkle.Tree()
    for x in data.split(b"\n")[:-1] if data else []:
        t.append(x)
    o = fmt.origin(disc, name)
    members[fmt.checkpoint_path(name, len(t))] = note.sign_note(note.format_checkpoint(o, len(t), t.root()),
                                                                 [note.Signer(o, seeds[OPERATOR])])


def sync_ledger(m, members, owner=OWNER, disc=DISC, seeds=None):
    """What the owner can do: approve a change to the reflection slot or the sealed_run block, so that the ledger
    gives the manifest's (LOCK-3), and sign the lock log's new checkpoint with the log key. A test that changes the
    block or the slot "with the owner going along" uses this, as it signed the manifest before the key roles split.
    A field that is absent, or not an object, is left to fail as it is."""
    rows = [jcs.loads(x) for x in members[fmt.log_path("lock")].split(b"\n") if x]
    if not rows or rows[0].get("type") != "roles":
        return
    state = {}
    for r in rows:
        if r.get("type") == "change" and r["data"].get("target") in ("reflection", "sealed-run"):
            state[r["data"]["target"]] = r["data"]["to"]
    parts = m.get("parts") if isinstance(m.get("parts"), dict) else {}
    want = {"reflection": parts.get("reflection"), "sealed-run": m.get(S.BLOCK)}
    agent = R.agent_of(rows[0]["data"])
    added = False
    for target in ("reflection", "sealed-run"):
        v = want[target]
        if not isinstance(v, dict) or R.value_digest(v) == state.get(target):
            continue
        d = {"from": state.get(target), "target": target, "to": R.value_digest(v), "value": v}
        last = rows[-1]
        d = approved("change", d, owner, last["time"], agent, after_row=fmt.digest(jcs.dumps(last)))
        row = {"data": d, "prev": fmt.digest(jcs.dumps(last)), "seq": last["seq"] + 1, "time": last["time"],
               "type": "change"}
        rows.append(row)
        added = True
    if added:
        members[fmt.log_path("lock")] = b"".join(jcs.dumps(r) + b"\n" for r in rows)
        sign_log(members, "lock", disc, seeds)


def manifest(members, papers, caps_b, disc=DISC, owner=OWNER, seeds=None, block=None):
    seeds = seeds or SEEDS
    logs, latest = {}, None
    for name in fmt.STANDARD_LOGS:
        data = members.get(fmt.log_path(name), b"")
        lines = data.split(b"\n")[:-1] if data else []
        logs[name] = {"rows": len(lines), "checkpoints": sorted(
            int(p.split("/")[2][:-5]) for p in members if p.startswith("witness/%s/" % name))}
        if lines:
            t = jcs.loads(lines[-1])["time"]
            latest = t if latest is None or t > latest else latest
    if block is None:
        block = block_of(seeds, disc)
    return {"format": fmt.FORMAT, "disc": disc, "profile": fmt.PROFILE_SEALED_RUN, "public": False, "as_of": latest,
            "keys": {"log": note.b64encode(ed25519.public_key(seeds[OPERATOR]))},
            "papers": papers, "growth": {"log": "growth", "proposals": {}},
            "parts": {"witness": {"logs": logs}, "lock": {"caps": fmt.digest(caps_b), "ledger": "lock"},
                      "reflection": REFLECTION},
            "members": [{"path": p, "sha256": fmt.digest(members[p]), "size": len(members[p])}
                        for p in sorted(members, key=lambda x: x.encode("utf-8"))],
            "left_out": sorted(fmt.ALWAYS_LEFT_OUT),
            S.BLOCK: block}


def pack(m, members, log_seed=None):
    """Sign a manifest with the log key (the operator's), and write the export."""
    log_seed = log_seed or SEEDS[OPERATOR]
    mb = jcs.dumps(m)
    sig = note.sign_note(fmt.manifest_sig_text(m["disc"], mb), [note.Signer(fmt.manifest_key_name(m["disc"]),
                                                                            log_seed)])
    entries = [("manifest.json", mb), ("manifest.sig", sig)] + [(e["path"], members[e["path"]]) for e in m["members"]
                                                                if e["path"] in members]
    return container.write(entries, fmt.time_seconds(m["as_of"]))


def build():
    """The example's members, and its export."""
    docs, events = documents()
    members = dict(docs)
    for path, roles in sorted(STATEMENT_SIGNERS.items()):
        sign_statement(members, path, roles)
    write_record(members, events)
    papers, caps_b = write_parts(members, plan(), time=fmt.format_time(S.iso_seconds(COMMITTED) * 1000))
    m = manifest(members, papers, caps_b)
    return members, pack(m, members)


def owner_vkey():
    return note.Verifier(fmt.owner_key_name(DISC), ed25519.public_key(OWNER)).vkey()


def _out_folder(argv, default, prog):
    """The OUT argument, read as tools/make_example_agent.py reads its own (out_folder there)."""
    import argparse
    ap = argparse.ArgumentParser(prog=prog, allow_abbrev=False,
                                 description="Write the example's three files into OUT (default %s), replacing any "
                                             "already there. The same bytes on every run." % os.path.relpath(
                                                 default, ROOT))
    ap.add_argument("out", nargs="?", metavar="OUT", help="the folder to write into (made if it is not there)")
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return None, e.code
    if a.out is not None and a.out.startswith("-"):              # "-" alone, or a name given after "--"
        ap.print_usage(sys.stderr)
        print("%s: error: %s starts with \"-\", which is taken for an option, never a folder; nothing was written"
              % (prog, a.out), file=sys.stderr)
        return None, 2
    out = a.out if a.out is not None else default
    if os.path.lexists(out) and not os.path.isdir(out):
        ap.print_usage(sys.stderr)
        print("%s: error: %s is there and is not a folder; nothing was written" % (prog, out), file=sys.stderr)
        return None, 2
    return out, None


def observer_vkey():
    return note.Verifier(S.signer_name(DISC, "observer"), ed25519.public_key(SEEDS["observer"]),
                         note.ALG_COSIGNATURE_V1).vkey()


def main(argv):
    """argv as sys.argv: the program's name, then at most one argument, OUT."""
    out, code = _out_folder(argv[1:], os.path.join(ROOT, "examples", "sealed-run"), "make_example_sealed_run.py")
    if out is None:
        return code
    os.makedirs(out, exist_ok=True)
    _, export = build()
    for name, data in (("example-sealed-run.disc", export), ("owner.vkey", (owner_vkey() + "\n").encode()),
                       ("observer.vkey", (observer_vkey() + "\n").encode())):
        with open(os.path.join(out, name), "wb") as f:
            f.write(data)
    print("wrote %s (%d bytes), owner.vkey and observer.vkey" % (os.path.join(out, "example-sealed-run.disc"),
                                                                 len(export)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
