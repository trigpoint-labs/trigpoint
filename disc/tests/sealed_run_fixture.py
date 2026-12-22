# SPDX-License-Identifier: Apache-2.0
"""The example sealed-run disc (examples/sealed-run/), and ways to change it, for the sealed-run profile's tests.

Every key here is an EXAMPLE KEY made from a published string (tools/make_example_sealed_run.py example_seed): every
signer can be played by the tests, so a change "with every signer going along" is signed again and only a
recomputation can catch it.
"""
import importlib.util
import json
import os

from trigpoint_disc import check as checker
from trigpoint_disc import container, fmt, jcs
from trigpoint_disc.profiles import sealed_run as S

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE = os.path.join(ROOT, "examples", "sealed-run", "example-sealed-run.disc")


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


E = _load("make_example_sealed_run", "tools/make_example_sealed_run.py")
OWNER = E.OWNER
OPERATOR = E.SEEDS[E.OPERATOR]
ALL = list(E.ROLES)
ENVELOPE_SIGNERS = ["observer", "operator"]


def seed(role):
    return E.SEEDS[role]


def example():
    with open(EXAMPLE, "rb") as f:
        return f.read()


def unpack(export):
    """(manifest dict, {path: bytes} of every member)."""
    ents = container.read(export)
    return jcs.loads(ents[0].data), {e.name: e.data for e in ents[2:]}


def pack(m, members, owner=OWNER, mutate=None):
    """Sign a manifest over the members as they now stand, and write the export: the owner approves a change to the
    reflection slot or the sealed_run block when the manifest's differs from the ledger's (E.sync_ledger, as the
    owner signed the manifest before the key roles split), and the log key (the operator's) signs the manifest.
    mutate(m) changes the manifest after the logs and members are listed in it; the owner goes along with what it
    does to the slot and the block, as when it signed the manifest whole. owner None: no approval is added, and
    only the log key signs."""
    m = json.loads(json.dumps(m))
    if owner is not None:
        want = json.loads(json.dumps(m))
        if mutate:
            mutate(want)
        E.sync_ledger(want, members, owner)
    logs = {}
    latest = None
    for p in members:
        if p.startswith("logs/") and p.endswith(".jsonl"):
            name = p[5:-6]
            lines = members[p].split(b"\n")[:-1] if members[p] else []
            logs[name] = {"rows": len(lines), "checkpoints": sorted(
                int(q.split("/")[2][:-5]) for q in members if q.startswith("witness/%s/" % name))}
            if lines:
                t = jcs.loads(lines[-1])["time"]
                latest = t if latest is None or t > latest else latest
    m["parts"]["witness"]["logs"] = logs
    m["as_of"] = latest
    m["members"] = [{"path": p, "sha256": fmt.digest(members[p]), "size": len(members[p])}
                    for p in sorted(members, key=lambda x: x.encode("utf-8"))]
    if mutate:
        mutate(m)
    return E.pack(m, members)


def doc(members, path):
    return jcs.loads(members[path])


def put_doc(members, path, obj):
    """Write a document the way the example writes them (indented, keys sorted)."""
    members[path] = E.put(obj)


def sign_statement(members, path, roles):
    """What the run signers do together: sign the statement on a member as it now stands."""
    E.sign_statement(members, path, roles)


def fix_pointer(members, envelope, key, path):
    """Name the member's new digest in an envelope (open or close), at env[key] or in its intake list."""
    env = doc(members, envelope)
    if key == "intake":
        for w in env["intake"]:
            if S.FOLDER + w["file"] == path:
                w["sha256"] = fmt.digest(members[path])
    else:
        env[key]["sha256"] = fmt.digest(members[path])
    put_doc(members, envelope, env)


def events(members):
    return [jcs.loads(x)["data"]["event"] for x in members["logs/record.jsonl"].split(b"\n") if x]


def relog(members, evs, cosigners=("observer",), rows_fn=None, rechain=True):
    """What the operator and its cosigners can do together: write the record log afresh from events (rechain:
    repair the events' own seq and prev), and sign and cosign a checkpoint at each checkpoint statement's size."""
    start = doc(members, S.OPEN)["schedule"]["start"]
    if rechain:
        prev = fmt.GENESIS
        for i, ev in enumerate(evs):
            ev["seq"], ev["prev"] = i, prev
            prev = S.event_digest(ev)
    E.write_record(members, evs, start=start, cosigners=cosigners, rows_fn=rows_fn)


def restate(members):
    """Point every checkpoint statement at the stream as it now stands."""
    evs = events(members)
    for name in S.checkpoint_statements(members):
        cp = doc(members, S.CHECKPOINTS + name)
        cp["public_head"] = S.event_digest(evs[cp["at_seq"]])
        put_doc(members, S.CHECKPOINTS + name, cp)


def heads(members):
    """Point the close envelope and the result sheet at the stream's head, and sign both again."""
    head = S.event_digest(events(members)[-1])
    cl, sheet = doc(members, S.CLOSE), doc(members, S.SHEET)
    cl["events_head"] = head
    sheet["inputs"]["events_head"] = head
    put_doc(members, S.SHEET, sheet)
    sign_statement(members, S.SHEET, ENVELOPE_SIGNERS)
    put_doc(members, S.CLOSE, cl)
    fix_pointer(members, S.CLOSE, "result_sheet", S.SHEET)
    sign_statement(members, S.CLOSE, ENVELOPE_SIGNERS)


def reseal(members, fn):
    """Change the sealed plan with fn, and commit to it again: a new commitment, named again in the open envelope,
    which every signer signs again. Only the checks that read the plan's content can catch the change."""
    s = doc(members, S.SEALED)
    fn(s["plan"])
    put_doc(members, S.SEALED, s)
    com = doc(members, S.COMMIT)
    com["commitment"] = S.commitment(s["plan"], s["salt"])
    put_doc(members, S.COMMIT, com)
    sign_statement(members, S.COMMIT, ["operator"])
    fix_pointer(members, S.OPEN, "plan_commit", S.COMMIT)
    sign_statement(members, S.OPEN, ALL)


def new_sheet(members, sheet):
    """Write a result sheet, name it in the close envelope, and sign both again."""
    put_doc(members, S.SHEET, sheet)
    sign_statement(members, S.SHEET, ENVELOPE_SIGNERS)
    fix_pointer(members, S.CLOSE, "result_sheet", S.SHEET)
    sign_statement(members, S.CLOSE, ENVELOPE_SIGNERS)


def run(export, **kw):
    disc, rep = checker.read_export(export)
    return checker.check(disc, rep, **kw)
