# SPDX-License-Identifier: Apache-2.0
"""Deterministic test discs.

The keys here are TEST KEYS: each seed is the SHA-256 of a published string, so anyone can make them. They sign
nothing but test fixtures. Never use them for a real disc.
"""
import hashlib
import os
import shutil

from trigpoint_disc import container, fmt, jcs, note, place
from trigpoint_disc import check as checker


def _rb(path):
    with open(path, "rb") as f:
        return f.read()


def _wb(path, data):
    with open(path, "wb") as f:
        f.write(data)


def _wt(path, text):
    with open(path, "w") as f:
        f.write(text)


def test_seed(label):
    return hashlib.sha256(("trigpoint-disc TEST KEY, published, not secret: " + label).encode()).digest()


OWNER = test_seed("owner")
LOG = test_seed("log")
OTHER = test_seed("someone else")
WITNESS = test_seed("witness")
WITNESS_NAME = "witness.example.invalid"

T0_MS = 1764000000000          # 2025-11-24T16:00:00.000Z


def t(ms_offset):
    return fmt.format_time(T0_MS + ms_offset)


HARNESS = {"name": "example-harness/1.0", "sha256": fmt.digest(b"example harness tree")}
BRAIN = {"name": "example-provider/model-1", "sha256": fmt.digest(b"example brain config")}
REFLECTION = {"trigger": {"notable": 5, "rows": 2000, "runs": 20}, "min_gap_s": 3600, "max_gap_s": 604800,
              "budget": {"proposals": 3, "tokens": 200000, "minutes": 20}, "lands_in": "growth"}
CAPS = {"spend_cents_per_day": 500, "tool_calls_per_hour": 120, "hosts": 4}
PAPERS = {
    "charter.md": b"# Charter\n\nHelp the owner keep the garden plan up to date.\n",
    "boundaries.md": b"# Boundaries\n\nAsk before spending. Never send mail.\n",
    "map.md": b"# Map\n\n- plans/: the garden plans\n- notes/: field notes\n",
}


def genesis_nonce(disc):
    """A test disc's genesis_nonce (ROLE-3), from a published string, so that a test disc rebuilds byte for byte. A
    real disc's are random (trigpoint-disc init draws them from os.urandom)."""
    return hashlib.sha256(("trigpoint-disc TEST genesis nonce, published, not secret: " + disc).encode()).hexdigest()[:32]


def witness_signer():
    return note.Signer(WITNESS_NAME, WITNESS)


def witness_vkey():
    return note.Verifier(WITNESS_NAME, note.ed25519.public_key(WITNESS), note.ALG_COSIGNATURE_V1).vkey()


def build(path, disc="example-disc", record_rows=20, every=None, cosign=True, growth=True):
    """A disc with papers, caps, a reflection slot, a seal, `record_rows` record rows in all (the seal included),
    a record checkpoint every `every` rows, two proposals (one accepted and carried out, one declined), and
    (cosign) a test witness's cosignature on every checkpoint, as a witness that saw each one would make."""
    p = place.Place.create(path, disc, OWNER, LOG, PAPERS, CAPS, REFLECTION, HARNESS, BRAIN, t(0),
                           genesis_nonce=genesis_nonce(disc))
    clock = 1000
    if growth:
        p.propose("tidy-map", b"Add a line for seeds/ to the map.\n", "paper:map.md", t(clock), via="reflection")
        p.decide("tidy-map", True, OWNER, t(clock + 10), note_text="yes")
        p.checkpoint(LOG, logs=["growth"])
        p.change_paper("map.md", PAPERS["map.md"] + b"- seeds/: the seed list\n", OWNER, t(clock + 20),
                       growth="tidy-map")
        p.propose("more-spend", b"Raise the daily spend cap.\n", "caps", t(clock + 30))
        p.decide("more-spend", False, OWNER, t(clock + 40))
        p.seal(HARNESS, BRAIN, t(clock + 50))
        clock += 100
    every = every or record_rows
    n = len(p.rows("record"))
    batch = []
    while n < record_rows:
        batch.append(("step", {"i": n, "kind": "tool-call", "tool": "t%d" % (n % 7), "bytes": (n * 37) % 4096},
                      t(clock + n * 1000)))
        n += 1
        if n % every == 0 or n == record_rows:
            p.append_many("record", batch)
            batch = []
            p.checkpoint(LOG, logs=["record"])
    p.checkpoint(LOG)
    if cosign:
        for log in p.logs():
            for s in p.checkpoint_sizes(log):
                _cosign(p, log, s, 1764500000 + s)
    p.sign(LOG)
    return p


def holder(path):
    """A Place for the holder of the log key rewriting it on purpose, to make a disc a checker must refuse: its
    writes skip the check against the manifest the log key last signed (Place.signed_state, SPEC.md ROLE-7), which
    keeps a party with no key from having the holder sign a place it changed. No command of the release does this."""
    p = place.Place(path)
    p._trust_place = True
    return p


def _cosign(p, log, size, ts):
    rel = fmt.checkpoint_path(log, size)
    text, _ = note.parse_note(p.read(rel))
    p.add_cosignature(log, size, note.cosign(text, witness_signer(), ts))


# ---------------------------------------------------------------- tampering helpers

def entries_of(data):
    return [(e.name, e.data) for e in container.read(data)]


def repack(entries, like):
    """Write entries with the mtime of the export `like`."""
    mtime = container.read(like)[0].mtime
    return container.write(entries, mtime)


def resign_place(path, log_seed=LOG):
    """What a holder of the log key can do: sign a fresh manifest over the place as it now stands, and pack it,
    without asking the checker. (The log key signs the manifest: MSIG-2.)"""
    p = place.Place(path)
    files = p.member_files()
    mb = jcs.dumps(p.build_manifest(False, files))
    sig = note.sign_note(fmt.manifest_sig_text(p.disc, mb), [note.Signer(fmt.manifest_key_name(p.disc), log_seed)])
    entries = [("manifest.json", mb), ("manifest.sig", sig)]
    entries += [(k, files[k]) for k in sorted(files, key=lambda x: x.encode("utf-8"))]
    return container.write(entries, fmt.time_seconds(jcs.loads(mb)["as_of"]))


def resign_manifest(data, mutate, log_seed=LOG):
    """Change the manifest of an export with mutate(dict), and sign it again with the log key, as the daemon that
    holds it can (MSIG-2)."""
    ents = entries_of(data)
    m = jcs.loads(ents[0][1])
    mutate(m)
    mb = jcs.dumps(m)
    sig = note.sign_note(fmt.manifest_sig_text(m["disc"], mb), [note.Signer(fmt.manifest_key_name(m["disc"]),
                                                                            log_seed)])
    return repack([("manifest.json", mb), ("manifest.sig", sig)] + ents[2:], data)


def unpack(data, path):
    """Write an export's entries into a directory without checking it (for building tampered cases)."""
    if os.path.exists(path):
        shutil.rmtree(path)
    for name, b in entries_of(data):
        full = os.path.join(path, *name.split("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as f:
            f.write(b)


def run_check(data, **kw):
    disc, rep = checker.read_export(data)
    return checker.check(disc, rep, **kw)


# ---------------------------------------------------------------- the D4 and D5 cases

def _raw_entry(name, data, mtime, typeflag=b"0", linkname=b"", prefix=b""):
    h = bytearray(container.header("x", len(data), mtime))
    nb = name.encode()
    h[0:100] = nb[:100] + b"\0" * (100 - len(nb[:100]))
    h[156:157] = typeflag
    h[157:157 + len(linkname)] = linkname
    h[345:345 + len(prefix)] = prefix
    h[148:156] = b" " * 8
    h[148:156] = b"%06o\0 " % sum(h)
    body = data if typeflag == b"0" else b""
    return bytes(h) + body + b"\0" * (-len(body) % 512)


def d4_cases(export, base_place, work):
    """The eight generic tamper cases of PREREG D4, as exports. Returns [(case, sub-case, bytes, expected class)]."""
    import shutil as _sh
    ents = entries_of(export)
    mtime = container.read(export)[0].mtime
    out = []
    # 1. a changed byte in a member
    out.append(("1", "a changed byte in papers/charter.md", repack(
        [(n, b[:5] + bytes([b[5] ^ 1]) + b[6:] if n == "papers/charter.md" else b) for n, b in ents], export),
        "changed-member"))
    out.append(("1", "a changed byte in logs/record.jsonl", repack(
        [(n, b.replace(b'"bytes":37', b'"bytes":38', 1) if n == "logs/record.jsonl" else b) for n, b in ents],
        export), "changed-member"))
    # 2. a removed member
    out.append(("2", "papers/map.md removed", repack([e for e in ents if e[0] != "papers/map.md"], export),
                "removed-member"))
    out.append(("2", "a checkpoint removed", repack([e for e in ents if e[0] != "witness/record/10.note"], export),
                "removed-member"))
    # 3. an added member
    out.append(("3", "papers/extra.md added", repack(ents + [("papers/extra.md", b"more\n")], export),
                "added-member"))
    out.append(("3", "a file outside the format added", repack(ents + [("notes.txt", b"more\n")], export),
                "added-member"))
    # 4. the manifest edited after signing
    mb = ents[0][1].replace(b'"tokens":200000', b'"tokens":900000')
    out.append(("4", "the reflection budget raised in manifest.json", repack([("manifest.json", mb)] + ents[1:],
                                                                             export), "manifest-edited"))
    # 5. a signature by another key
    m = jcs.loads(ents[0][1])
    sig = note.sign_note(fmt.manifest_sig_text(m["disc"], ents[0][1]),
                         [note.Signer(fmt.manifest_key_name(m["disc"]), OTHER)])
    out.append(("5", "manifest.sig signed by another key", repack([ents[0], ("manifest.sig", sig)] + ents[2:],
                                                                  export), "wrong-key"))
    # 6. a log row changed under a signed checkpoint (the manifest signed again by the log key, which signs it; the
    # checkpoints are not signed again)
    d = os.path.join(work, "d4-6")
    _sh.rmtree(d, ignore_errors=True)
    _sh.copytree(base_place, d)
    path = os.path.join(d, "logs", "record.jsonl")
    rows = [jcs.loads(x) for x in _rb(path).split(b"\n") if x]
    rows[5]["data"]["bytes"] += 1
    prev = fmt.GENESIS
    for i, r in enumerate(rows):
        r["seq"], r["prev"] = i, prev
        prev = fmt.digest(jcs.dumps(r))
    _wb(path, b"".join(jcs.dumps(r) + b"\n" for r in rows))
    out.append(("6", "record row 5 changed and the chain repaired; manifest re-signed by the log key",
                resign_place(d), "row-changed"))
    # 7. a log cut back under a signed checkpoint
    d = os.path.join(work, "d4-7")
    _sh.rmtree(d, ignore_errors=True)
    _sh.copytree(base_place, d)
    path = os.path.join(d, "logs", "record.jsonl")
    lines = _rb(path).split(b"\n")[:-1]
    _wb(path, b"".join(x + b"\n" for x in lines[:-4]))
    out.append(("7", "the record cut by 4 rows; manifest re-signed by the log key", resign_place(d), "log-cut"))
    # 8. a member renamed, or a path escaping the disc
    out.append(("8", "papers/map.md renamed to papers/map2.md", repack(
        [("papers/map2.md", b) if n == "papers/map.md" else (n, b) for n, b in ents], export), "renamed-member"))
    body = export[:-1024]
    out.append(("8", "an entry named ../escape", body + _raw_entry("../escape", b"x\n", mtime) + b"\0" * 1024,
                "unsafe-path"))
    out.append(("8", "an entry with an absolute path", body + _raw_entry("/tmp/escape", b"x\n", mtime)
                + b"\0" * 1024, "unsafe-path"))
    out.append(("8", "a symbolic link entry", body + _raw_entry("papers/link", b"", mtime, b"2", b"/etc/passwd")
                + b"\0" * 1024, "unsafe-path"))
    out.append(("8", "a hard link entry", body + _raw_entry("papers/hard", b"", mtime, b"1", b"papers/map.md")
                + b"\0" * 1024, "unsafe-path"))
    return out


D5_FIELDS = {"witness": ("logs",), "lock": ("caps", "ledger"),
             "reflection": ("trigger", "min_gap_s", "max_gap_s", "budget", "lands_in")}


def d5_cases(export, log_seed=LOG):
    """PREREG D5: for each standard part, a fork that removes it (re-signed, and not), and forks that empty each of
    its required fields (re-signed). The manifest is signed again by the log key, which signs it now (MSIG-2); D5's
    "re-signs the manifest with the owner's own key" was written when the owner key signed it. Returns [(part, how,
    bytes, expected text)]."""
    ents = entries_of(export)
    out = []
    for part, fields in D5_FIELDS.items():
        out.append((part, "removed, manifest re-signed by the log key",
                    resign_manifest(export, lambda m, part=part: m["parts"].pop(part), log_seed),
                    "not a Trigpoint disc: %s missing" % part))
        m = jcs.loads(ents[0][1])
        m["parts"].pop(part)
        out.append((part, "removed, manifest not re-signed",
                    repack([("manifest.json", jcs.dumps(m))] + ents[1:], export),
                    "not a Trigpoint disc: %s missing" % part))
        for field in fields:
            empty = {"logs": {}, "caps": "", "ledger": "", "trigger": {}, "min_gap_s": None, "max_gap_s": None,
                     "budget": {}, "lands_in": ""}[field]
            out.append((part, "%s emptied, manifest re-signed" % field,
                        resign_manifest(export, lambda m, part=part, field=field, empty=empty:
                                        m["parts"][part].update({field: empty}), log_seed),
                        "not a Trigpoint disc: %s lacks %s" % (part, field)))
    return out


# ---------------------------------------------------------------- PREREG D2

D2_EDIT_AT = 1234


def d2_edits(lines, m):
    """The five D2 edits of a log's lines (bytes, no newlines), each before size m. Returns {name: lines}."""
    i = D2_EDIT_AT
    assert i + 1 < m
    changed = list(lines)
    b = bytearray(changed[i])
    k = b.index(b'"bytes":') + len(b'"bytes":')
    b[k] = ord("1") if b[k] != ord("1") else ord("2")          # one byte, and the row stays valid JSON
    changed[i] = bytes(b)
    swapped = list(lines)
    swapped[i], swapped[i + 1] = swapped[i + 1], swapped[i]
    return {
        "a changed byte in row %d" % i: changed,
        "row %d removed" % i: lines[:i] + lines[i + 1:],
        "rows %d and %d swapped" % (i, i + 1): swapped,
        "cut back to %d rows, below %d" % (m - 10000, m): lines[:m - 10000],
        "a row inserted before row %d" % i: lines[:i] + [lines[i]] + lines[i:],
    }


def legacy_head(data):
    """The flat head of the old box: rows, bytes and the SHA-256 of the whole file."""
    return {"rows": data.count(b"\n"), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def write_log_lines(place_path, log, lines):
    _wb(os.path.join(place_path, "logs", log + ".jsonl"), b"".join(x + b"\n" for x in lines))


def rechain(lines):
    """Repair seq, prev and the order of times over edited lines, as a holder of the keys rewriting history would."""
    out, prev, last = [], fmt.GENESIS, None
    for i, ln in enumerate(lines):
        r = jcs.loads(ln)
        r["seq"], r["prev"] = i, prev
        if last is not None and r["time"] < last:
            r["time"] = last
        last = r["time"]
        b = jcs.dumps(r)
        prev = fmt.digest(b)
        out.append(b)
    return out
