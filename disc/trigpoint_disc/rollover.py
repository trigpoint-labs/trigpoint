# SPDX-License-Identifier: Apache-2.0
"""Rollover: archive discs and the offloaded row (SPEC.md section 9.5, rc4), the calls a daemon makes to offload
the oldest rows of a log beside record, lock and growth.

    digest = write_archive(place, out, {"calls": 41203, "daemon": 3910}, "2027-01", log_seed)   # design 4.2 step 3
    plan = prepare_offloaded(place, out, walk_digest, log_seed)        # step 5's checks, before the door is held
    seq = commit_offloaded(place, plan, log_seed)                      # step 5's writes, door held: short
    drop(place, out, log_seed)                                         # step 6, door held, right after the commit

write_archive writes an archive place: the disc as its log key last signed it, in public form, with each log it
offloads holding only the range [its current cut, K). Each log is read and written as a stream; the archive is
written into a new folder beside `out`, each file and folder synced, checked there as the checker checks a place, and
only then renamed to `out`. prepare_offloaded makes every check of the offloaded row that names that archive (the
archive alone, ARC-1; against the place as it stands, byte for byte, ARC-3; the row against OFF-1 to OFF-4), writing
nothing and holding no lock, and returns a plan (JSON) that binds the beginning of each log it read.
commit_offloaded checks the place (ROLE-7) and that those beginnings are still the place's (only rows appended
since), then checkpoints the logs the archive cuts, writes the row, checkpoints those logs and the record log, and
signs, so that the manifest the row is signed with lists no row of a cut log above its last checkpoint.
write_offloaded_and_sign is the two in one call; write_offloaded writes the row alone (and refuses a cut log with a
row above its last checkpoint). drop rewrites each cut log from its cut (by streaming: a temporary file, a copy from
the byte offset, a rename), removes its checkpoint members at or below the cut and signs, after checking that the
archive is byte for byte the one the row names and that the place's rows are the archive's; run again, it finishes
a drop stopped part way. Once a log is dropped, every writer of this library reads it from its cut (Place._base),
and the next sign takes the place (Place._cut_since). A log whose last offloaded row is not dropped yet takes no
second offload (write_archive and prepare_offloaded refuse it), except the same row run again after a crash, which
is recognised and not written twice. A place dropped from a manifest that listed rows above a cut log's last
checkpoint (reachable only by signing by hand, or with an older writer) is taken back with undrop, from the archive:
the drop's inverse. Each refuses, before anything is written, what a rule forbids: DiscError naming the rule (exit
1), NotUsable for an argument it cannot use (exit 2). None needs an owner's approval (owner's question 1: none).
"""
import os
import shutil
import tempfile

from . import check as checker
from . import fmt, jcs, note, safeio
from .place import DiscError, NotUsable, Place, Refused, no_key_marks, output_problem, writer_lock  # noqa: F401


def _refuse(rule, why):
    raise DiscError("%s (SPEC.md %s): nothing was written" % (why, rule))


def _offloads(p, record=None):
    """The place's offloaded rows (check.Offload), in the order of its record log (record: its bytes, read once)."""
    rec = checker.Disc(None, None, {fmt.log_path("record"): (p.read(fmt.log_path("record")) or b"")
                                    if record is None else record}, [])
    return checker._read_offloads(rec)


def _latest(offl, log):
    """The latest offloaded row naming log (check.Offload) and its range (from, to), or (None, None)."""
    entries = checker._named(offl).get(log) or []
    if not entries or entries[-1][1] is None:
        return None, None
    o, r = entries[-1]
    return o, (r[0], r[1])


def _pending(p, offl, log):
    """The latest offloaded row naming log when its rows are not dropped yet (the log's file still begins at the
    row's from: the moment between design 4.2's steps 5 and 6), else None. A log's cut is the latest such row's to,
    whether or not it was dropped (OFF-4: from is the log's previous cut)."""
    o, rng = _latest(offl, log)
    if o is None:
        return None
    base = p._base(log)
    return o if (base[0] if base else 0) != rng[1] else None


def _cut(offl, log):
    """The log's cut: the to of the latest offloaded row naming it, or 0 (OFF-4)."""
    return (_latest(offl, log)[1] or (0, 0))[1]


def _seed_ok(log_seed):
    if not isinstance(log_seed, (bytes, bytearray)) or len(log_seed) != 32:
        raise NotUsable("the log key is a 32-byte Ed25519 seed (a log key file's, as trigpoint-disc reads it); "
                        "nothing was written")


def _place_ok(place_path):
    from .place import place_problem
    why = place_problem(place_path) if isinstance(place_path, (str, os.PathLike)) else "no place was named"
    if why:
        raise NotUsable(why)


def _agent_place(place_path, log_seed, p=None):
    _place_ok(place_path)
    _seed_ok(log_seed)
    p = p or Place(place_path)
    p.writable()                                   # MEM-6, ARC-2, PUB-2, readable logs, the signed state (ROLE-7)
    if p.settings["profile"] != fmt.PROFILE_AGENT:
        _refuse("OFF-1", "only an agent disc offloads rows; this is a %s disc" % p.settings["profile"])
    p._log_key_check(log_seed)
    return p


def _cosigned_by_named(p, text, sigs, what):
    """OFF-4: when the disc names witnesses, the cut is a checkpoint every named Ed25519 witness (type 0x04) has
    cosigned. A named ML-DSA-44 witness (type 0x06) is not asked for: this version cannot check its cosignature."""
    for w in p.settings.get("witnesses") or []:
        v = note.witness_key(w)
        if not isinstance(v, note.Verifier):
            continue
        if not any(sg.name == v.name and sg.kid == v.cosig_key_id and note.check_cosignature(text, sg, v) is not None
                   for sg in sigs):
            _refuse("OFF-4", "%s is not cosigned by %s, a witness the disc names: the cut is a checkpoint every named "
                             "witness has cosigned (wait for its cosignature, then try again)" % (what, v.name))


def write_archive(place_path, out_path, logs, period, log_seed):
    """Write the archive of `logs` ({log name: K}) of the place at place_path into a new place at out_path, signed by
    the log key; returns the digest of its manifest.json (the `archive` an offloaded row names). The archive is the
    disc as its log key last signed it, in public form: the record, lock and growth logs and their checkpoints as the
    signed manifest lists them, lock/caps.json, and each log of `logs` holding rows [its current cut, K) with its
    checkpoints above the cut and at or below K (ARC-1). Refused, nothing written: a log that never moves (OFF-1);
    a K that is not above the log's cut, is not a checkpoint size the signed manifest lists, or would leave the log
    no row (OFF-2, OFF-4); a checkpoint at K that a witness the disc names has not cosigned (OFF-4); a period that is
    not YYYY-MM[-N], is an earlier offloaded row's, or is not the month of the newest row archived (OFF-4, ARC-1); a
    place whose rows, caps or log key have moved on since its manifest was signed (sign it first); and an archive the
    checker would refuse.

    Each log is read as a stream and written into the archive as one (L-4): no log is held whole. The archive is
    written into a new folder beside `out`, each file and folder synced, checked there as the checker checks a place
    (one member at a time), and only then renamed to `out`; a refusal removes the folder, so nothing is left."""
    why = output_problem(out_path, "the archive")
    if why:
        raise NotUsable(why)
    if os.path.lexists(out_path) and (os.path.islink(out_path) or not os.path.isdir(out_path)
                                      or os.listdir(out_path)):
        raise NotUsable("an archive goes into a new folder, or an empty one: %s is not one; nothing was written"
                        % out_path)
    if not os.path.isdir(os.path.dirname(os.path.abspath(out_path))):
        raise NotUsable("there is no folder %s to write the archive in: make it first; nothing was written"
                        % os.path.dirname(os.path.abspath(out_path)))
    if not isinstance(logs, dict) or not logs:
        raise NotUsable("name at least one log to offload, as LOG=K; nothing was written")
    p = _agent_place(place_path, log_seed)
    m = jcs.loads(p.read("manifest.json"), ints_only=True)
    logs_m = m["parts"]["witness"]["logs"]
    listed = {e["path"]: e for e in m["members"]}
    if m["keys"]["log"] != note.b64encode(_public(log_seed)):
        _refuse("ROLE-7", "the place's manifest was signed by another log key than the one in force: sign it first")
    if not isinstance(period, str) or not fmt.PERIOD.fullmatch(period):
        _refuse("OFF-4", "the period %r is not YYYY-MM, with -N after it if the month has more than one" % (period,))
    offl = _offloads(p)
    if any(o.data is not None and o.data.get("period") == period for o in offl):
        _refuse("OFF-4", "the period %s names an earlier offloaded row's archive: give the month another number "
                         "(%s-2, say)" % (period, period[:7]))
    m_record = logs_m["record"]["rows"]
    if any(o.i >= m_record for o in offl):
        _refuse("ROLE-7", "an offloaded row was written after the manifest was signed: sign the place first")
    previous = None
    for o in offl:
        if o.data is not None and fmt.is_digest(o.data.get("archive")):
            previous = o.data["archive"]
    # what goes into the archive: each log a prefix of the place's file (a byte count), each other file whole
    files = set()                    # the checkpoint members it copies, each read when it is written
    prefixes = {}                    # rel -> the byte count of the place's log file the archive holds
    for std in fmt.STANDARD_LOGS:
        rel = fmt.log_path(std)
        prefixes[rel] = listed[rel]["size"]
        for n in logs_m[std]["checkpoints"]:
            files.add(fmt.checkpoint_path(std, n))
    caps = p.read("lock/caps.json")
    if caps is None or fmt.digest(caps) != m["parts"]["lock"]["caps"]:
        _refuse("ROLE-7", "the caps changed since the manifest was signed: sign the place first")
    files.add("lock/caps.json")
    witness_logs = {std: {"rows": logs_m[std]["rows"], "checkpoints": list(logs_m[std]["checkpoints"])}
                    for std in fmt.STANDARD_LOGS}
    ranges, newest = {}, None
    for log, K in sorted(logs.items()):
        if log in fmt.NEVER_OFFLOADED:
            _refuse("OFF-1", "the %s log is never offloaded: only a log beside record, lock and growth is" % log)
        if not isinstance(log, str) or log not in logs_m or not fmt.LOG_NAME.fullmatch(log):
            raise NotUsable("the place's signed manifest lists no log %r; nothing was written" % (log,))
        if isinstance(K, bool) or not isinstance(K, int):
            raise NotUsable("the cut of log %s is not a whole number: %r; nothing was written" % (log, K))
        base = p._base(log)
        start = base[0] if base else 0
        waiting = _pending(p, offl, log)
        if waiting is not None:
            _refuse("OFF-4", "log %s's last offloaded row (record row %d, archive %s, period %s) has not been dropped "
                             "yet: drop its rows first (design 4.2 step 6); a second offload before that would name a "
                             "range that does not begin at the log's cut (%d)" % (
                                 log, waiting.i, waiting.data.get("archive"), waiting.data.get("period"),
                                 _cut(offl, log)))
        if logs_m[log].get("from", 0) != start:
            _refuse("ROLE-7", "log %s was cut since the manifest was signed: sign the place first" % log)
        if K <= start:
            _refuse("OFF-4", "log %s's cut at %d is not above its current cut (%d)" % (log, K, start))
        if K not in logs_m[log]["checkpoints"]:
            _refuse("OFF-4", "log %s has no checkpoint at %d that the signed manifest lists: a cut is at a "
                             "checkpoint's size (its checkpoints: %s)" % (log, K, logs_m[log]["checkpoints"][-8:]))
        if len(p._tree(log)) <= K:
            _refuse("OFF-2", "a cut of log %s at %d would leave it no row (it has %s): a cut leaves at least one row, "
                             "the first the log's file then holds" % (log, K, fmt.plural(len(p._tree(log)), "row")))
        member = p.read(fmt.checkpoint_path(log, K))
        text, sigs = note.parse_note(member)
        _cosigned_by_named(p, text, sigs, "log %s's checkpoint at %d" % (log, K))
        rel = fmt.log_path(log)
        off, last = _line_offset(p, rel, K - start)          # rows [start, K): the file's first K - start lines
        prefixes[rel] = off
        sizes = [n for n in logs_m[log]["checkpoints"] if start < n <= K]
        for n in sizes:
            files.add(fmt.checkpoint_path(log, n))
        witness_logs[log] = {"rows": K, "checkpoints": sizes}
        if start:
            witness_logs[log]["from"] = start
        ranges[log] = {"from": start, "to": K}
        t = jcs.loads(last, ints_only=True)["time"]
        newest = t if newest is None or t > newest else newest
    if period[:7] != newest[:7]:
        _refuse("ARC-1", "the period %s is not the month of the newest row it archives (%s, UTC): name the archive "
                         "%s" % (period, newest[:7], newest[:7]))
    parent = os.path.dirname(os.path.abspath(out_path))
    tmp = tempfile.mkdtemp(dir=parent, prefix=".archive-")
    try:
        built = safeio.Root(tmp)
        digests, as_of = {}, None
        for rel, n in sorted(prefixes.items()):
            cp = _Copy(p, rel, n)
            built.write_stream(rel, cp, sync=False)
            digests[rel] = (cp.digest(), cp.size)
            if cp.last is not None:
                t = jcs.loads(cp.last, ints_only=True)["time"]
                as_of = t if as_of is None or t > as_of else as_of
        for rel in sorted(files):
            b = caps if rel == "lock/caps.json" else p.read(rel)
            no_key_marks(rel, b)                   # MEM-5, each file as it is copied, before the folder is named
            built.write(rel, b, new=True)
            digests[rel] = (fmt.digest(b), len(b))
        pw = {"logs": witness_logs}
        if m["parts"]["witness"].get("witnesses"):
            pw["witnesses"] = m["parts"]["witness"]["witnesses"]
        manifest = {
            "format": fmt.FORMAT, "disc": m["disc"], "profile": fmt.PROFILE_ARCHIVE, "public": True, "as_of": as_of,
            "keys": m["keys"], "papers": m["papers"], "growth": m["growth"],
            "parts": {"witness": pw, "lock": m["parts"]["lock"], "reflection": m["parts"]["reflection"]},
            "members": [{"path": rel, "sha256": digests[rel][0], "size": digests[rel][1]}
                        for rel in sorted(digests, key=lambda x: x.encode("utf-8"))],
            "left_out": sorted(fmt.ALWAYS_LEFT_OUT + fmt.PUBLIC_LEFT_OUT),
            "archive": {"of": m["disc"], "period": period, "logs": ranges, "previous": previous},
        }
        disc_id = m["disc"]
        del m, listed
        mb = jcs.dumps(manifest)
        del manifest
        sig = note.sign_note(fmt.manifest_sig_text(disc_id, mb), [note.Signer(fmt.manifest_key_name(disc_id),
                                                                              log_seed)])
        no_key_marks("manifest.json", mb)
        no_key_marks("manifest.sig", sig)
        built.write("manifest.json", mb, new=True)
        built.write("manifest.sig", sig, new=True)
        # checked as the checker checks a place, one member at a time (L-2), before it is given its name
        disc, rep = checker.read_place(tmp)
        rep = checker.check(disc, rep)
        del disc
        if rep.failures:
            raise Refused(rep, "the archive")
        _sync_tree(tmp)
        os.chmod(tmp, 0o755)
        os.replace(tmp, out_path)
        _fsync(parent, directory=True)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return fmt.digest(mb)


class _Copy:
    """The first n bytes of a place's file, in parts (an iterator for safeio's write_stream), with their digest,
    their size, the last line they hold, and MEM-5's scan (DiscError, naming the file, for a private key's mark)."""

    def __init__(self, p, rel, n):
        import hashlib
        self.p, self.rel, self.n = p, rel, n
        self.h, self.size, self.last = hashlib.sha256(), 0, None

    def __iter__(self):
        f = self.p.root.open_read(self.rel)
        if f is None:
            return
        over = max(len(m) for m in fmt.SECRET_MARKERS) - 1
        tail, carry = b"", b""
        with f:
            while self.size < self.n:
                b = f.read(min(1 << 20, self.n - self.size))
                if not b:
                    break
                no_key_marks(self.rel, tail + b)
                tail = (tail + b)[-over:]
                self.h.update(b)
                self.size += len(b)
                j = b.rfind(b"\n")
                if j >= 0:
                    i = b.rfind(b"\n", 0, j)
                    self.last = (carry + b[:j]) if i < 0 else b[i + 1:j]
                    carry = b[j + 1:]
                else:
                    carry += b
                yield b

    def digest(self):
        return "sha256:" + self.h.hexdigest()


def _line_offset(p, rel, nlines):
    """(the byte count of the place's file's first nlines lines, the last of them), the file read as a stream."""
    f = p.root.open_read(rel)
    off, seen, last, carry = 0, 0, None, b""
    with f:
        while seen < nlines:
            b = f.read(1 << 20)
            if not b:
                break
            c = b.count(b"\n")
            if seen + c < nlines:
                seen += c
                off += len(b)
                j = b.rfind(b"\n")
                if j >= 0:
                    i = b.rfind(b"\n", 0, j)
                    last = (carry + b[:j]) if i < 0 else b[i + 1:j]
                    carry = b[j + 1:]
                else:
                    carry += b
                continue
            pos = -1
            for _ in range(nlines - seen):
                prev = pos
                pos = b.find(b"\n", pos + 1)
            last = (carry + b[:pos]) if prev < 0 else b[prev + 1:pos]
            off += pos + 1
            seen = nlines
    return off, last


def _sync_tree(top, threads=8):
    """fsync every file under top, several at a time (a journal commits them together: tens of thousands of
    checkpoint members take seconds, not minutes), then every folder, the deepest first."""
    from concurrent.futures import ThreadPoolExecutor
    dirs, files = [top], []
    for d, sub, names in os.walk(top):
        files += [os.path.join(d, n) for n in names]
        dirs += [os.path.join(d, x) for x in sub]
    with ThreadPoolExecutor(threads) as ex:
        list(ex.map(_fsync, files, chunksize=64))
    for d in sorted(dirs, key=len, reverse=True):
        _fsync(d, directory=True)


def _public(seed):
    from . import ed25519
    return ed25519.public_key(seed)


def _fsync(path, directory=False):
    fd = os.open(path, os.O_RDONLY | (getattr(os, "O_DIRECTORY", 0) if directory else 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_place(out_path, files):
    """Write a place whole or not at all: every file into a new folder beside out_path, each file and folder synced,
    then the folder given out_path's name (an empty folder there is replaced) and its parent synced."""
    parent = os.path.dirname(os.path.abspath(out_path))
    tmp = tempfile.mkdtemp(dir=parent, prefix=".archive-")
    try:
        built = safeio.Root(tmp)
        for rel, b in files:
            built.write(rel, b, new=True)
        dirs = {tmp}
        for rel, _ in files:
            _fsync(os.path.join(tmp, *rel.split("/")))
            parts = rel.split("/")[:-1]
            for i in range(1, len(parts) + 1):
                dirs.add(os.path.join(tmp, *parts[:i]))
        for d in sorted(dirs, key=len, reverse=True):
            _fsync(d, directory=True)
        os.chmod(tmp, 0o755)
        os.replace(tmp, out_path)
        _fsync(parent, directory=True)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def read_archive(path):
    """An archive (a place or an export) as (Disc, Report), checked alone. NotUsable when it cannot be read."""
    if not isinstance(path, (str, os.PathLike)) or not os.path.exists(path):
        raise NotUsable("there is no archive at %s (a place or an export); nothing was written" % (path,))
    if os.path.isdir(path):
        disc, rep = checker.read_place(path)
    else:
        disc, rep = checker.read_export(safeio.read_input(path))
    if disc is None:
        raise NotUsable("%s is not a readable disc; nothing was written" % path)
    return disc, checker.check(disc, rep)


def write_offloaded(place_path, archive_path, walk, log_seed, time=None):
    """Write the offloaded row naming the archive at archive_path (a place or an export) at the end of the place's
    record log; returns its seq. Everything _plan_offloaded checks is checked before anything is written. A row
    that names this very archive, its ranges and this walk, whose logs are each dropped or still waiting for the
    drop, is the same offload run again after a crash: recognised, its seq returned, nothing written; the same
    archive with another walk is refused."""
    with writer_lock(place_path):                   # checked and written under the place's writer lock
        kind, seq, p, data, _ = _plan_offloaded(place_path, archive_path, walk, log_seed, checkpointed=True)
        if kind == "again":
            return seq
        return p._append("record", [(fmt.OFFLOADED, data, time or fmt.now())])


def prepare_offloaded(place_path, archive_path, walk, log_seed):
    """Design 4.2 step 5's checks, made before the daemon holds its door (L-3): every check write_offloaded makes
    (_plan_offloaded), each log read as a stream, nothing written. Returns the plan, a JSON object for
    commit_offloaded: the row to write (or the seq of the same row written before a crash), the logs it cuts, and
    what it was checked against: the byte count and digest of the beginning of each log it read (the record log, the
    standard logs the archive copies, and each cut log up to its cut), which commit_offloaded checks are still the
    place's (a log is only appended to meanwhile)."""
    kind, seq, p, data, bind = _plan_offloaded(place_path, archive_path, walk, log_seed, checkpointed=False)
    cut = sorted(data["logs"]) if data is not None else sorted(p.rows("record")[seq]["data"]["logs"])
    return {"plan": "trigpoint offloaded row", "version": 1, "disc": p.disc, "kind": kind, "seq": seq, "row": data,
            "cut": cut, "bind": {rel: [n, dg] for rel, (n, dg) in sorted(bind.items())}}


def commit_offloaded(place_path, plan, log_seed, time=None, before_write=None):
    """Design 4.2 step 5's writes, for a daemon that holds its door around them (L-3; no row written meanwhile),
    under the place's writer lock (place.writer_lock): the place checked as every writer checks it (ROLE-7), and no
    temporary file left in it by a stopped write (refused, naming it: move it out, then run again); the plan's logs
    checked to begin as they did when the plan was made (only appended to since; no offloaded row written since but
    this plan's own); then a checkpoint of every log the row cuts, the row, a checkpoint of those logs and the record
    log, and the manifest signed (before_write as Place.sign takes it). Short: no log is read whole and nothing
    prepare_offloaded checked is checked again. Returns the row's seq. Run again with the same plan after a stop, it
    finds the row it wrote (or the plan's own "again"), writes no second one, and signs again."""
    if not (isinstance(plan, dict) and plan.get("plan") == "trigpoint offloaded row" and plan.get("version") == 1
            and plan.get("kind") in ("new", "again") and isinstance(plan.get("cut"), list)
            and isinstance(plan.get("bind"), dict)):
        raise NotUsable("that is not a plan prepare_offloaded made; nothing was written")
    _place_ok(place_path)
    with writer_lock(place_path), Place(place_path).one_reading() as p:
        # the checks judge one reading of each log, and the writes below are each a command that reads again
        p = _agent_place(place_path, log_seed, p)
        if plan.get("disc") != p.disc:
            raise NotUsable("the plan is for the disc %r, not %r; nothing was written" % (plan.get("disc"), p.disc))
        _no_strays(p)
        rec = fmt.log_path("record")
        for rel, (n, dg) in sorted(plan["bind"].items()):
            if fmt.allowed_member(rel) != "log":
                raise NotUsable("that is not a plan prepare_offloaded made; nothing was written")
            ls = p._state(rel[5:-6], prefix=n)
            if ls is None or ls.size < n or "sha256:" + ls.prefixes[n].hex() != dg:
                _refuse("ARC-3", "%s no longer begins with the %s it held when the plan was made: the place changed "
                                 "other than by rows appended; prepare the offload again"
                        % (rel, fmt.plural(n, "byte")))
        n = plan["bind"].get(rec, [0])[0]
        after = _offloaded_after(p, n)
        seq, cut, kind = plan.get("seq"), sorted(plan["cut"]), plan["kind"]
        if after:
            mine = kind == "new" and len(after) == 1 and jcs.dumps(after[0][1]) == jcs.dumps(plan["row"])
            if not mine:
                _refuse("OFF-4", "an offloaded row was written in the record log since the plan was made; prepare the "
                                 "offload again")
            kind, seq = "again", after[0][0]          # the row this plan wrote, before a stop: not written twice
        if kind == "new":
            Place(place_path).checkpoint(log_seed, logs=cut)
            p = Place(place_path)
            seq = p._append("record", [(fmt.OFFLOADED, plan["row"], time or fmt.now())])
        p = Place(place_path)
        p.checkpoint(log_seed, logs=cut + ["record"])
        p.sign(log_seed, before_write=before_write)
        return seq


def _no_strays(p):
    """Refused (NotUsable), before anything is written: a temporary file ("~tmp-") a stopped write left in the place.
    It is no member, and sign refuses a place that holds one (MEM-2): left there, the command would stop after its
    first write."""
    for rel, kind, _ in p.root.walk():
        if (kind == "file" and rel.split("/")[-1].startswith(safeio.TMP_PREFIX)
                and os.path.join(p.path, *rel.split("/")) not in safeio.IN_PROGRESS):
            raise NotUsable("the place holds %s, a temporary file a write stopped part way left (it is no member, and "
                            "no manifest can list it): move it out of the place (a daemon's start does), then run "
                            "again; nothing was written" % rel)


def _offloaded_after(p, n):
    """[(seq, data)] of the offloaded rows of the place's record log past its first n bytes."""
    f = p.root.open_read(fmt.log_path("record"))
    if f is None:
        return []
    tag = b'"type":"' + fmt.OFFLOADED.encode() + b'"'
    out = []
    with f:
        f.seek(n)
        for line in f:
            if tag in line:
                try:
                    row = jcs.loads(line.rstrip(b"\n"), ints_only=True)
                except jcs.JCSError:
                    continue
                if isinstance(row, dict) and row.get("type") == fmt.OFFLOADED:
                    out.append((row.get("seq"), row.get("data")))
    return out


def _plan_offloaded(place_path, archive_path, walk, log_seed, checkpointed=True):
    """Every check of write_offloaded, writing nothing: ("again", seq, p, None, bind) for the same offload run again,
    ("new", None, p, data, bind) for a row to write; bind: {log path: (byte count, digest)} of the beginning of each
    log read (prepare_offloaded's plan). checkpointed: also refuse a cut log with a row above its last checkpoint
    (write_offloaded_and_sign plans without it first, since it checkpoints them itself).

    The row is not signed by write_offloaded: write_offloaded_and_sign does step 5 whole (design 4.2). Refused, nothing
    written: a walk that is not a digest (OFF-4); an archive the
    checker refuses alone, or that is not of this disc (ARC-1, ARC-3); an archive whose ranges do not start at each
    log's current cut, whose period is an earlier row's, or whose previous is not the last row's archive (OFF-4,
    ARC-3); a range whose end is not a checkpoint the place holds, signed by the log key and cosigned by every witness
    the disc names, or would leave the log no row (OFF-2, OFF-4); and any byte of the archive that is not the place's
    (ARC-3): its copies of record, lock and growth are prefixes of the place's, its rows of each log are the place's,
    and its final checkpoints and frontiers are the place's. Every log is read as a stream (L-2, L-3). The checks
    judge one reading of each log (Place.one_reading); the Place returned reads the place again."""
    _place_ok(place_path)
    p = Place(place_path)
    with p.one_reading():
        return _plan_checks(p, place_path, archive_path, walk, log_seed, checkpointed)


def _plan_checks(p, place_path, archive_path, walk, log_seed, checkpointed):
    p = _agent_place(place_path, log_seed, p)
    if not fmt.is_digest(walk):
        _refuse("OFF-4", "the walk is the digest of the walk's row (sha256: and 64 lowercase hex digits), not %r"
                % (walk[:80] if isinstance(walk, str) else walk,))
    adisc, arep = read_archive(archive_path)
    if arep.failures:
        raise Refused(arep, "the archive (checked alone)")
    am = jcs.loads(adisc.manifest, ints_only=True)
    if am.get("profile") != fmt.PROFILE_ARCHIVE:
        _refuse("ARC-1", "%s is not an archive (its profile is %r)" % (archive_path, am.get("profile")))
    if am["disc"] != p.disc:
        _refuse("ARC-3", "the archive is of the disc %r, not %r" % (am["disc"], p.disc))
    block = am["archive"]
    rec = fmt.log_path("record")
    rec_bytes = p.read(rec) or b""
    bind = {rec: (len(rec_bytes), fmt.digest(rec_bytes))}
    offl = _offloads(p, rec_bytes)
    digest = fmt.digest(adisc.manifest)
    ranges = {log: (e["from"], e["to"]) for log, e in block["logs"].items()}
    last = offl[-1] if offl else None
    if (last is not None and last.data is not None and last.data.get("archive") == digest
            and {log: (e.get("from"), e.get("to")) for log, e in (last.data.get("logs") or {}).items()
                 if isinstance(e, dict)} == ranges):
        # the same row, run again after a crash (step 5, or part of the drop, done): each of its logs is waiting for
        # the drop or dropped; recognised, nothing new written
        for log, (f, t) in sorted(ranges.items()):
            base = p._base(log)
            start = base[0] if base else 0
            if _latest(offl, log)[0] is not last or start not in (f, t):
                _refuse("OFF-4", "record row %d already names this archive, but log %s begins at row %d, neither the "
                                 "range's from (%d, not yet dropped) nor its to (%d, dropped): the place is not one this "
                                 "offload left; check it with trigpoint-verify --archive" % (last.i, log, start, f, t))
        if last.data.get("walk") != walk:
            _refuse("OFF-4", "record row %d already names this archive, with the walk %s, not %s: the same offload "
                             "run again names the same walk" % (last.i, last.data.get("walk"), walk))
        return "again", last.i, p, None, bind
    for log in sorted(ranges):
        waiting = _pending(p, offl, log)
        if waiting is not None:
            _refuse("OFF-4", "log %s's last offloaded row (record row %d, archive %s) has not been dropped yet, and "
                             "this archive is not the one it names: drop its rows first (design 4.2 step 6)"
                             % (log, waiting.i, waiting.data.get("archive")))
    if any(o.data is not None and o.data.get("period") == block["period"] for o in offl):
        _refuse("OFF-4", "the period %s names an earlier offloaded row's archive" % block["period"])
    previous = None
    for o in offl:
        if o.data is not None and fmt.is_digest(o.data.get("archive")):
            previous = o.data["archive"]
    if block["previous"] != previous:
        _refuse("ARC-3", "the archive's previous is %s, but the last offloaded row names %s: the archive was written "
                         "before another offload" % (block["previous"], previous))
    for std in fmt.STANDARD_LOGS:
        rel = fmt.log_path(std)
        its = checker._chunks(adisc.members, rel) if rel in adisc.members else []
        mine = (_place_chunks(p, rel) if std != "record" else [rec_bytes])
        if not checker._starts_with(mine, its):
            _refuse("ARC-3", "the archive's copy of the %s log is not a prefix of the place's" % std)
        if std != "record":
            n, dg = checker._size_digest(adisc.members, rel) if rel in adisc.members else (0, fmt.digest(b""))
            bind[rel] = (n, dg)
    for rel in list(adisc.members):
        if fmt.allowed_member(rel) == "checkpoint" and rel.split("/")[1] in fmt.STANDARD_LOGS:
            b = adisc.members[rel]
            cur = p.read(rel)
            if cur is None or note.parse_note(cur)[0] != note.parse_note(b)[0]:
                _refuse("ARC-3", "the archive's checkpoint %s is not the place's" % rel)
    logs = {}
    for log, e in sorted(block["logs"].items()):
        f, t = e["from"], e["to"]
        base = p._base(log)
        start = base[0] if base else 0
        if f != _cut(offl, log):
            _refuse("OFF-4", "the archive's range of log %s begins at %d, but the log's current cut is %d" % (
                log, f, _cut(offl, log)))
        tree = p._tree(log)
        sizes = p.checkpoint_sizes(log)
        if checkpointed and (not sizes or sizes[-1] != len(tree)):
            # the manifest the row is signed with must list no row of a cut log above its last checkpoint, or no
            # writer could take the place once its rows are dropped (Place._cut_since): checkpoint it first, and
            # sign with no row between (write_offloaded_and_sign does all three)
            _refuse("OFF-4", "log %s has %s, above its last checkpoint (%s): checkpoint it before the offloaded row is "
                             "written, and sign with no row between (rollover.write_offloaded_and_sign does it)" % (
                                 log, fmt.plural(len(tree), "row"), sizes[-1] if sizes else "none"))
        if len(tree) <= t:
            _refuse("OFF-2", "a cut of log %s at %d would leave it no row (it has %s): a cut leaves at least one row"
                    % (log, t, fmt.plural(len(tree), "row")))
        rel = fmt.checkpoint_path(log, t)
        member = p.read(rel)
        if member is None:
            _refuse("OFF-4", "log %s has no checkpoint at %d: a cut is at a checkpoint's size" % (log, t))
        text, sigs = note.parse_note(member)
        origin = fmt.origin(p.disc, log)
        if text != note.format_checkpoint(origin, t, tree.root(t)):
            _refuse("ROLE-7", "%s is not the checkpoint the place's rows give at %d" % (rel, t))
        lv = note.Verifier(origin, _public(log_seed))
        if not any(sg.name == lv.name and sg.kid == lv.note_key_id and lv.check(text, sg.sig) for sg in sigs):
            _refuse("OFF-3", "%s carries no valid signature by the log key: run checkpoint first" % rel)
        _cosigned_by_named(p, text, sigs, "log %s's checkpoint at %d" % (log, t))
        if adisc.members.get(rel) != member:
            _refuse("ARC-3", "the archive's %s is not byte for byte the place's" % rel)
        # the place's rows [f, t) against the archive's, both read as streams, side by side; the place's frontier
        # at t, and the frontier the archive's base gives over those rows, from the same read
        ainfo = arep.logs.get(log)
        same, frontier, afrontier, off, dg = _compare_rows(p, log, base, start, f, t, adisc,
                                                           ainfo.base if ainfo is not None else None)
        if not same:
            _refuse("ARC-3", "the archive's rows of log %s are not the place's rows %d to %d" % (log, f, t - 1))
        if afrontier != frontier:
            _refuse("ARC-3", "the archive's rows of log %s do not give the place's frontier at %d" % (log, t))
        bind[fmt.log_path(log)] = (off, dg)
        logs[log] = {"from": f, "to": t, "checkpoint": member.decode("utf-8"),
                     "frontier": fmt.frontier_field(frontier)}
    data = {"period": block["period"], "archive": fmt.digest(adisc.manifest), "previous": previous, "logs": logs,
            "walk": walk}
    return "new", None, p, data, bind


def _place_chunks(p, rel):
    f = p.root.open_read(rel)
    if f is None:
        return
    with f:
        while True:
            b = f.read(1 << 20)
            if not b:
                return
            yield b


def _compare_rows(p, log, base, start, f, t, adisc, abase):
    """One read of the place's log as a stream, beside the archive's: whether the place's rows [f, t) are the
    archive's rows (exactly those), the place's frontier at t (its tree from its base), the frontier at t of the
    tree begun at f from the archive's base over the same rows (None when that base is not at f), and the byte
    count and digest of the place's file through row t - 1, the bytes compared (what the plan binds)."""
    import hashlib
    from .place import _fr_add, _fr_from_base, leaf_hash
    fr, n = _fr_from_base(base)
    afr, an = _fr_from_base((abase.k, abase.frontier) if abase is not None else None)
    if an != f:
        afr = None
    arel = fmt.log_path(log)
    alines = checker._Lines(checker._chunks(adisc.members, arel) if arel in adisc.members else [])
    h, consumed, same = hashlib.sha256(), 0, True
    i, buf = start, b""
    try:
        for chunk in _place_chunks(p, fmt.log_path(log)):
            data = buf + chunk if buf else chunk
            pos = 0
            while i < t:
                j = data.find(b"\n", pos)
                if j < 0:
                    break
                line = data[pos:j]
                leaf = leaf_hash(line)
                _fr_add(fr, leaf)
                if i >= f:
                    a = next(alines, None)
                    if a is None or checker._line_key(a) != checker._line_key(line):
                        same = False
                    if afr is not None:
                        _fr_add(afr, leaf)
                pos = j + 1
                i += 1
            h.update(data[:pos] if pos < len(data) else data)
            consumed += pos
            buf = data[pos:]
            if i >= t:
                break
        if i < t or next(alines, None) is not None:
            same = False
    finally:
        alines.drain()
    return same, [x for _, x in fr], ([x for _, x in afr] if afr is not None else None), consumed, \
        "sha256:" + h.hexdigest()


def write_offloaded_and_sign(place_path, archive_path, walk, log_seed, time=None):
    """Design 4.2 step 5 in one call, for a daemon that holds its door around it (no row written meanwhile):
    prepare_offloaded then commit_offloaded. So the manifest the row is signed with lists no row of a cut log above its
    last checkpoint, and the place takes the drop (step 6). Returns the row's seq. Run again after a crash with the
    same archive, it recognises the row it wrote, writes no second one, and signs again."""
    return commit_offloaded(place_path, prepare_offloaded(place_path, archive_path, walk, log_seed), log_seed, time)


offload_and_sign = write_offloaded_and_sign     # the name stage 2's daemon (branch walk1) looks for; the same call


def _archive_as_listed(archive_path):
    """(Disc, its manifest) of the archive at archive_path, whose every member's bytes are the ones its manifest
    lists (each read as a stream, its size and digest), with nothing beside them; refused (ARC-1) otherwise. Not
    the archive's whole check (read_archive): the drop needs only that it is, byte for byte, the archive an offloaded
    row names (by its manifest's digest), which prepare_offloaded checked whole, and against the place."""
    if not isinstance(archive_path, (str, os.PathLike)) or not os.path.exists(archive_path):
        raise NotUsable("there is no archive at %s (a place or an export); nothing was written" % (archive_path,))
    if os.path.isdir(archive_path):
        adisc, arep = checker.read_place(archive_path)
    else:
        adisc, arep = checker.read_export(safeio.read_input(archive_path))
    if adisc is None or adisc.manifest is None or arep.failures:
        raise NotUsable("%s is not a readable disc; nothing was written" % archive_path)
    try:
        am = jcs.loads(adisc.manifest, ints_only=True)
        listed = {e["path"]: (e["sha256"], e["size"]) for e in am["members"]}
    except (jcs.JCSError, KeyError, TypeError) as e:
        raise NotUsable("%s's manifest.json cannot be read (%s); nothing was written" % (archive_path, e)) from None
    if am.get("profile") != fmt.PROFILE_ARCHIVE:
        _refuse("ARC-1", "%s is not an archive (its profile is %r)" % (archive_path, am.get("profile")))
    if set(listed) != set(adisc.members) or adisc.refused:
        _refuse("ARC-1", "%s does not hold exactly the members its manifest lists" % archive_path)
    for rel, (dg, size) in sorted(listed.items()):
        if checker._size_digest(adisc.members, rel) != (size, dg):
            _refuse("ARC-1", "the archive's %s is not the one its manifest lists" % rel)
    return adisc, {"archive": am.get("archive")}          # all the drop reads of it (its members list not kept)


def drop(place_path, archive_path, log_seed, before_write=None):
    """Design 4.2 step 6, the drop (L-3), under the place's writer lock (place.writer_lock): for each log the
    archive's offloaded row cuts, its file rewritten from its cut (the bytes from row `to` on streamed into a
    temporary file beside it, which is given the log's name; any row written to the old file meanwhile is carried
    over after it), its checkpoint members at or below the cut removed, and the manifest signed (before_write as
    Place.sign takes it; first a checkpoint of each of those logs whose rows go above its largest checkpoint: a row
    carried over, or one written in the place before a drop refused part way is run again). For a daemon that holds its door around it,
    right after commit_offloaded's sign. Returns the logs it rewrote.

    Checked first, nothing written if any fails: no temporary file a stopped write left is in the place; the
    archive is, byte for byte, the one the place's latest offloaded row for each of its logs names
    (_archive_as_listed: its manifest's digest, every member's bytes); the place is the one the log key signed with
    that row (ROLE-7, and the manifest lists the row) and lists no row of a cut log above its last checkpoint (or no
    writer could take it after the drop: OFF-4); and each log's rows [from, to) in the place are exactly the
    archive's rows, byte for byte, both read as streams. A drop stopped part way (a log rewritten, a checkpoint
    removed) is run again to finish it: a log already rewritten from its cut is left as it is. undrop is its inverse
    for the one place no writer takes (see undrop).

    The checkpoint member at `to` is removed with the others: the archive keeps it as it was when the archive was
    written, and the offloaded row as it was when the row was planned. A witness's cosignature added to the place's
    member after that is not kept anywhere (a witness that cosigns it again cosigns the row's final checkpoint)."""
    _place_ok(place_path)
    _seed_ok(log_seed)
    adisc, am = _archive_as_listed(archive_path)
    with writer_lock(place_path):
        p = Place(place_path)
        p.root.scan()
        p.refuse_if_archive()
        p.refuse_if_public()
        if p.settings["profile"] != fmt.PROFILE_AGENT:
            _refuse("OFF-1", "only an agent disc offloads rows; this is a %s disc" % p.settings["profile"])
        p._log_key_check(log_seed)
        p._finish_manifest()
        _no_strays(p)
        digest = fmt.digest(adisc.manifest)
        block = am.get("archive") if isinstance(am.get("archive"), dict) else {}
        ranges = {log: (e.get("from"), e.get("to")) for log, e in (block.get("logs") or {}).items()
                  if isinstance(e, dict)}
        offl = _offloads(p)
        row = next((o for o in offl if o.data is not None and o.data.get("archive") == digest), None)
        if row is None or {log: (e.get("from"), e.get("to")) for log, e in (row.data.get("logs") or {}).items()
                           if isinstance(e, dict)} != ranges or not ranges:
            _refuse("ARC-3", "no offloaded row of the place names this archive (%s) with its ranges: it holds no rows "
                             "the place offloaded" % digest)
        waiting, done = [], []
        for log, (f, t) in sorted(ranges.items()):
            if _latest(offl, log)[0] is not row:
                _refuse("OFF-4", "a later offloaded row names log %s: the drop is the latest row's" % log)
            base = p._base(log)
            start = base[0] if base else 0
            if start == t:
                done.append(log)
            elif start == f:
                waiting.append(log)
            else:
                _refuse("OFF-2", "log %s begins at row %d, neither the range's from (%d) nor its to (%d): the place is "
                                 "not one this offload left" % (log, start, f, t))
        if waiting and not done:
            # the place as the log key signed it, with the row; and the drop leaves one a writer takes
            # (Place._cut_since)
            p.writable()
            logs_m = jcs.loads(p.read("manifest.json"), ints_only=True)["parts"]["witness"]["logs"]
            if logs_m["record"]["rows"] <= row.i:
                _refuse("ROLE-7", "record row %d, the offloaded row, is not in the manifest the log key signed: sign "
                                  "first (commit_offloaded does it), then drop" % row.i)
            for log in waiting:
                cps = [n for n in logs_m[log].get("checkpoints", []) if isinstance(n, int)]
                if not cps or max(cps) < logs_m[log]["rows"]:
                    _refuse("OFF-4", "the signed manifest lists rows of log %s above its last checkpoint: a place "
                                     "dropped so could not be shown to be the signed one; checkpoint, then sign with "
                                     "no row between, then drop" % log)
        plan = []
        for log in waiting:
            f, t = ranges[log]
            rel = fmt.log_path(log)
            off, _ = _line_offset(p, rel, t - f)
            n, _ = checker._size_digest(adisc.members, rel)
            if off != n or not checker._starts_with(_place_chunks(p, rel), checker._chunks(adisc.members, rel)):
                _refuse("ARC-3", "the archive's rows of log %s are not the place's rows %d to %d, byte for byte: "
                                 "nothing is dropped" % (log, f, t - 1))
            plan.append((log, rel, off))
        cut = list(done)                              # the logs this drop (or one before it) has cut
        for log, rel, off in plan:
            _rewrite_from(p, rel, off, cut)
            cut.append(log)
        for log, (f, t) in sorted(ranges.items()):
            p.root.remove_many("witness/" + log, [fmt.checkpoint_path(log, size).split("/")[-1]
                                                  for size in p.checkpoint_sizes(log) if size <= t])
        # every log of the drop whose rows go above its largest checkpoint (the final checkpoint of its base counts,
        # at its cut: OFF-3) is checkpointed before the manifest is signed (WIT-4): rows carried over during the
        # drop, and, when a drop refused part way is run again, rows written in the place meanwhile
        above = [log for log, (f, t) in sorted(ranges.items())
                 if t + _line_count(p, fmt.log_path(log)) > max([t] + p.checkpoint_sizes(log))]
        if above:
            Place(place_path).checkpoint(log_seed, logs=above)
        Place(place_path).sign(log_seed, before_write=before_write)
        return [log for log, _, _ in plan]


def _line_count(p, rel):
    """The number of whole lines (rows) of the place's file rel, read as a stream."""
    n = 0
    for b in _place_chunks(p, rel):
        n += b.count(b"\n")
    return n


def _rewrite_from(p, rel, off, cut=()):
    """The place's log rel rewritten from byte off: its bytes from off on streamed into a temporary file beside it,
    which is given its name. Rows written to the old file after the copy read it are carried over to the new one only
    when they are exactly the rows this library appended there meanwhile (under its writer lock: place._WATCH),
    whole; anything else (bytes a program outside the library wrote, or half a row) is refused before the new file
    is named, or the cut undone after it, so nothing is cut from this log (NotUsable). cut: the logs of the same
    drop already cut, which a refusal names (the place is then half dropped until the drop runs again: L-4).
    Returns whether anything was carried over."""
    from . import place as P

    def refusal(what):
        if not cut:
            return NotUsable("%s; stop the program writing in the place, then drop again" % what)
        return NotUsable("%s; but this drop has already cut %s %s, so the place is half dropped: no writer takes it, "
                         "and the checker fails it (OFF-2, MEM-4), until the drop is run again; stop the program "
                         "writing in the place, then drop again, which cuts the rest, checkpoints each log it cut and "
                         "signs" % (what, "log" if len(cut) == 1 else "logs", ", ".join(cut)))
    src = p.root.open_read(rel)
    if src is None:
        raise refusal("%s is gone: nothing was dropped from it" % rel)
    key = os.path.realpath(os.path.join(p.path, *rel.split("/")))
    P._WATCH[key] = []
    carried = []
    try:
        with src:
            src.seek(off)

            def parts():
                while True:
                    b = src.read(1 << 20)
                    if not b:
                        return
                    yield b

            def last():
                more = src.read()
                if more:
                    mine = b"".join(P._WATCH.get(key, ()))
                    if more != mine or not more.endswith(b"\n"):
                        raise refusal("%s grew during the drop by %s this library did not write (or not a whole "
                                      "row): nothing was dropped from it" % (rel, fmt.plural(len(more), "byte")))
                    carried.append(more)
                return more
            p.root.write_stream(rel, parts(), before_rename=last)
            more = src.read()                         # written to the old file while the new one was named
            if more:
                mine = b"".join(P._WATCH.get(key, ()))[sum(len(x) for x in carried):]
                if more != mine or not more.endswith(b"\n"):
                    # the cut undone: the old file, as it now is, given its name again, so nothing is cut
                    src.seek(0)
                    p.root.write_stream(rel, parts())
                    raise refusal("%s grew during the drop by %s this library did not write (or not a whole row): "
                                  "nothing was dropped from it (the log is as it was, with those bytes)"
                                  % (rel, fmt.plural(len(more), "byte")))
                p.root.append(rel, more)
                carried.append(more)
        return bool(carried)
    finally:
        P._WATCH.pop(key, None)


def undrop(place_path, archive_path):
    """The way back from the one drop no writer can take: the manifest signed with the offloaded row listed rows of a
    cut log above its last checkpoint (Place.sign now refuses to sign such a manifest, and drop to drop it, so only a
    place signed or dropped by hand, or by an older writer, gets there), so the cut place cannot be shown to be the
    signed one (Place._cut_since). It puts the archive's rows of each log back in front of the place's, and its
    checkpoint members back: the inverse of the drop's file work, each log written as a stream. Then checkpoint every
    log and sign with no row between, and drop again. Refused, writing nothing: an archive that fails alone, or that
    no offloaded row of the place names (by its digest, with its ranges); a place whose logs are not cut at the
    archive's `to`, or whose first rows do not chain to the archive's last; and any place that is not in that state (a
    healthy dropped place, which a writer takes as it is, and one already put back). After writing it checks that the
    place is the one its manifest lists; if not, it puts every file back as it was and refuses. Returns the logs put
    back."""
    adisc, arep = read_archive(archive_path)
    if arep.failures:
        raise Refused(arep, "the archive (checked alone)")
    am = jcs.loads(adisc.manifest, ints_only=True)
    if am.get("profile") != fmt.PROFILE_ARCHIVE:
        _refuse("ARC-1", "%s is not an archive (its profile is %r)" % (archive_path, am.get("profile")))
    _place_ok(place_path)
    with writer_lock(place_path):
        return _undrop(place_path, adisc, am)


def _undrop(place_path, adisc, am):
    p = Place(place_path)
    p.root.scan()
    p.refuse_if_archive()
    p.refuse_if_public()
    digest = fmt.digest(adisc.manifest)
    block = am["archive"]
    ranges = {log: (e["from"], e["to"]) for log, e in block["logs"].items()}
    row = next((o for o in _offloads(p) if o.data is not None and o.data.get("archive") == digest), None)
    if row is None or {log: (e.get("from"), e.get("to")) for log, e in (row.data.get("logs") or {}).items()
                       if isinstance(e, dict)} != ranges:
        _refuse("ARC-3", "no offloaded row of the place names this archive (%s) with its ranges: it holds no rows "
                         "dropped from this place" % digest)
    try:
        m = jcs.loads(p.read("manifest.json"), ints_only=True)
        logs_m = m["parts"]["witness"]["logs"]
        members = {e["path"]: (e["sha256"], e["size"]) for e in m["members"]}
    except (jcs.JCSError, KeyError, TypeError) as e:
        raise NotUsable("the place's manifest.json cannot be read (%s); nothing was written" % e) from None
    plan = []
    for log, (f, t) in sorted(ranges.items()):
        rel = fmt.log_path(log)
        dg, size = members.get(rel, (None, None))
        ls = p._state(log, prefix=size) if dg is not None else p._state(log)
        if dg is not None and ls is not None and ls.size >= size and "sha256:" + ls.prefixes[size].hex() == dg:
            _refuse("ROLE-7", "log %s is as the place's signed manifest lists it: there is no drop to undo, and a "
                              "writer takes the place as it is" % log)
        first = p._first_line(rel)
        data = (first + b"\n") if first else (b"" if first is None else p._first_or_newline(log))
        why = p._cut_since(log, data, logs_m, members)
        if why is True:
            _refuse("ROLE-7", "the place takes the drop of log %s as it is (its signed manifest's rows of it lie under "
                              "its checkpoints): undrop is only for a drop no writer can take" % log)
        if not (isinstance(why, str) and "beyond its last" in why):
            _refuse("ROLE-7", "log %s is not in the state undrop is for%s" % (log, why or ""))
        alast = None
        lines = checker._Lines(checker._chunks(adisc.members, rel) if rel in adisc.members else [])
        for x in lines:
            alast = x
        try:
            row0 = jcs.loads(first, ints_only=True) if first else None
        except jcs.JCSError:
            row0 = None
        if (row0 is None or not isinstance(row0, dict) or alast is None or isinstance(alast, checker._Long)
                or row0.get("seq") != t or row0.get("prev") != fmt.digest(alast)):
            _refuse("OFF-2", "log %s does not begin, in the place, with row %d chained to the archive's last row: "
                             "this archive does not hold the rows dropped from it" % (log, t))
        cps = sorted(r for r in adisc.members if fmt.allowed_member(r) == "checkpoint"
                     and r.split("/")[1] == log and not p.root.exists(r))
        plan.append((log, rel, cps))
    written, backups = [], []
    try:
        for log, rel, cps in plan:
            for r in cps:
                p.root.write(r, adisc.members[r])
                written.append(r)
            bak = "logs/" + safeio.TMP_PREFIX + "undrop-" + log
            p.root.rename(rel, bak)
            backups.append((rel, bak))
            p.root.write_stream(rel, _chained(checker._chunks(adisc.members, rel), _place_chunks(p, bak)))
        Place(place_path).signed_state()
    except DiscError as e:
        for rel, bak in reversed(backups):
            p.root.rename(bak, rel)
        for r in reversed(written):
            p.root.remove(r)
        _refuse("ROLE-7", "with the archive's rows put back, the place is still not the one its manifest lists (%s); "
                          "every file was put back as it was" % e)
    for rel, bak in backups:
        p.root.remove(bak)
    return [log for log, _, _ in plan]


def _chained(*parts):
    for it in parts:
        for b in it:
            yield b


def fullness(place_path):
    """How full a place is (fmt.fullness): {"members", "offloadable_bytes", "fullness"}. A daemon's thresholds read
    it (80%: walk; 90%: refuse calls; owner's question 8: bytes beside members); the format reads none of it."""
    p = Place(place_path)
    files = p.member_files(read=False)
    size = 0
    for log in p.logs():
        if log not in fmt.NEVER_OFFLOADED:
            size += os.lstat(os.path.join(p.path, "logs", log + ".jsonl")).st_size
    return {"members": len(files), "offloadable_bytes": size, "fullness": fmt.fullness(len(files), size)}


__all__ = ["write_archive", "prepare_offloaded", "commit_offloaded", "write_offloaded", "write_offloaded_and_sign",
           "offload_and_sign", "drop", "undrop", "read_archive", "fullness"]
