# SPDX-License-Identifier: Apache-2.0
"""Shared test plumbing: a base disc built once, copies of it to damage, and assertions on reports."""
import contextlib
import os
import shutil
import tempfile
import unittest
from unittest import mock

from trigpoint_disc import approval as A
from trigpoint_disc import fmt, jcs, note, place
from trigpoint_disc import roles as R

from . import fixture as F


def fs_ignores_case(folder):
    """True when the file system holding folder takes two names that differ only in case as one file (APFS's
    default, a Mac's disk): probed, not judged from the OS."""
    d = tempfile.mkdtemp(prefix="case-", dir=folder)
    try:
        with open(os.path.join(d, "Probe"), "wb"):
            pass
        return os.path.exists(os.path.join(d, "probe"))
    finally:
        shutil.rmtree(d, ignore_errors=True)


def fs_takes_non_utf8_names(folder):
    """True when the file system holding folder can create a file whose name is not UTF-8 (APFS refuses one, errno
    EILSEQ): probed, not judged from the OS."""
    d = tempfile.mkdtemp(prefix="name-", dir=folder)
    try:
        with open(os.path.join(os.fsencode(d), b"caf\xe9"), "wb"):
            pass
        return True
    except OSError:
        return False
    finally:
        shutil.rmtree(d, ignore_errors=True)


@contextlib.contextmanager
def unguarded():
    """The writer with some of the rules it shares with the checker switched off (SEAL-1, SEAL-2, GROW-5, SRUN-8,
    SRUN-12, MAN-3's latest time, LOCK-1's null caps, the reflection slot's PART-1, REFL-1 and SRUN-12, and CHG-1's
    rules on a change row's value), so that a
    test can write what the checker must then refuse. The other rules (MEM-5, ROW-1, ROW-2, ROW-5, JCS-2, JCS-3)
    stay on: the tests that need them off write the bytes themselves."""
    with mock.patch.object(place.Place, "_profile_rules", lambda *a: None), \
            mock.patch.object(place.Place, "_carries_out", lambda *a: None), \
            mock.patch.object(place.Place, "_caps_rules", lambda *a: None), \
            mock.patch.object(place, "reflection_refusal", lambda *a: None), \
            mock.patch.object(place, "value_refusal", lambda *a: None), \
            mock.patch.object(fmt, "MAX_MTIME", 10 ** 15):
        yield


class DiscCase(unittest.TestCase):
    """setUpClass builds one small disc; each test damages a copy."""
    record_rows = 30
    every = 10

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tp-test-")
        cls.base = os.path.join(cls.tmp, "base")
        F.build(cls.base, record_rows=cls.record_rows, every=cls.every)
        cls.export = place.export_bytes(cls.base)
        cls.agent = place.Place(cls.base).agent()
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def copy(self):
        type(self).n += 1
        d = os.path.join(self.tmp, "c%d" % self.n)
        shutil.copytree(self.base, d)
        return d

    def fresh(self):
        type(self).n += 1
        return os.path.join(self.tmp, "f%d" % self.n)

    # --- assertions

    def assertFails(self, rep, must, cls=None, text=None):
        hits = [f for f in rep.failures if f.must == must and (cls is None or f.cls == cls)
                and (text is None or text in f.msg)]
        self.assertTrue(hits, "expected a failure %s %s %s; got:\n  %s" % (
            must, cls or "", text or "", "\n  ".join(str(f) for f in rep.failures) or "(none)"))
        self.assertEqual(rep.result, "fails")
        return hits

    def assertClean(self, rep):
        self.assertEqual(rep.failures, [], "\n".join(str(f) for f in rep.failures))
        self.assertIn(rep.result, ("witnessed", "consistent-unwitnessed", "unanchored"))

    # --- damage helpers

    def edit_log(self, d, log, fn, repair_chain=False):
        """fn(list of row dicts) -> list of row dicts; rewrites the log in JCS. repair_chain recomputes seq/prev."""
        path = os.path.join(d, "logs", log + ".jsonl")
        with open(path, "rb") as f:
            rows = [jcs.loads(x) for x in f.read().split(b"\n") if x]
        rows = fn(rows)
        if repair_chain:
            prev = fmt.GENESIS
            for i, r in enumerate(rows):
                r["seq"], r["prev"] = i, prev
                prev = fmt.digest(jcs.dumps(r))
        with open(path, "wb") as f:
            f.write(b"".join(jcs.dumps(r) + b"\n" for r in rows))

    def write(self, d, rel, data):
        full = os.path.join(d, *rel.split("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as f:
            f.write(data)

    def read(self, d, rel):
        with open(os.path.join(d, *rel.split("/")), "rb") as f:
            return f.read()

    def resign_check(self, d, **kw):
        """The owner re-signs the place as it stands; check the export."""
        return F.run_check(F.resign_place(d), **kw)

    def manifest_check(self, mutate, **kw):
        """Change the manifest and sign it again with the log key alone (what the daemon can do)."""
        return F.run_check(F.resign_manifest(self.export, mutate), **kw)

    def approved_check(self, mutate, time=None, **kw):
        """As manifest_check, but the owner goes along with what mutate does to the reflection slot and the witnesses
        named: an approved change sets each (the writer's own rules on the slot switched off, so that a slot the
        checker refuses can be approved and then judged), and the log key signs the result."""
        d = self.copy()
        p = place.Place(d)
        m = jcs.loads(jcs.dumps(p.build_manifest()))          # a copy: the place's own settings are not touched
        mutate(m)
        time = time or F.t(10 ** 9)
        with unguarded():
            refl = m["parts"].get("reflection")
            if isinstance(refl, dict) and refl != p.settings["reflection"]:
                p.change_reflection(refl, F.OWNER, time)
            ws = m["parts"]["witness"].get("witnesses")
            if ws != p.settings["witnesses"]:
                p.change_witnesses(ws, F.OWNER, time)
        p.checkpoint(F.LOG, logs=["lock"])
        return F.run_check(F.resign_manifest(F.resign_place(d), mutate), **kw)

    def edit_and_reapprove(self, d, log, fn, seed=F.OWNER):
        """Edit a log's rows with fn, then have the owner (seed) approve again, in place, every decision of the lock
        and growth logs that it had approved: each decision binds its place (after_row, lock_row, growth_row), so an
        edit the owner goes along with is approved again row by row. Checkpoints of both logs are signed again."""
        lock0, growth0 = self._rows(d, "lock"), self._rows(d, "growth")
        old = {"lock": [fmt.digest(jcs.dumps(r)) for r in lock0], "growth": [fmt.digest(jcs.dumps(r)) for r in growth0]}
        where = {log_: {dg: i for i, dg in enumerate(v)} for log_, v in old.items()}
        rows = {"lock": lock0, "growth": growth0}
        rows[log] = fn(rows[log])
        mine = R.LocalKey("ed25519", seed)
        agent = R.agent_of(rows["lock"][0]["data"]) if rows["lock"] and rows["lock"][0]["type"] == "roles" else None
        for _ in range(4):                   # references point back in time, so a few passes settle them
            new = {}
            for name in ("lock", "growth"):
                prev, digests = fmt.GENESIS, []
                for i, r in enumerate(rows[name]):
                    r["seq"], r["prev"] = i, prev
                    dec = r["data"].get("decision") if isinstance(r.get("data"), dict) else None
                    if isinstance(dec, dict) and r["data"].get("approval", {}).get("key") == mine.fingerprint:
                        other = "growth" if name == "lock" else "lock"
                        ref = {}
                        for f in ("lock_row", "growth_row"):
                            if f in dec:
                                j = where[other].get(dec[f])
                                ref[f] = dec[f] if j is None or j >= len(rows[other]) or dec[f] == fmt.GENESIS \
                                    else fmt.digest(jcs.dumps(rows[other][j]))
                        prior = None
                        if r["type"] == "roles" and r["data"].get("seq"):
                            prior = [x for x in rows[name][:i] if x["type"] == "roles"][-1]["data"]
                        target = None
                        if r["type"] in ("accept", "decline"):
                            target = next((x["data"]["target"] for x in rows[name][:i] if x["type"] == "propose"
                                           and x["data"]["id"] == r["data"]["id"]), None)
                        r["data"] = approve(r["type"], r["data"], r["time"], seed, agent, target, prior,
                                            after_row=prev, **ref)
                    prev = fmt.digest(jcs.dumps(r))
                    digests.append(prev)
                new[name] = digests
            for name in ("lock", "growth"):
                where[name].update({dg: i for i, dg in enumerate(new[name])})
        for name in ("lock", "growth"):
            with open(os.path.join(d, "logs", name + ".jsonl"), "wb") as f:
                f.write(b"".join(jcs.dumps(r) + b"\n" for r in rows[name]))
            self.relog_checkpoints(d, name)

    @staticmethod
    def _rows(d, log):
        with open(os.path.join(d, "logs", log + ".jsonl"), "rb") as f:
            return [jcs.loads(x) for x in f.read().split(b"\n") if x]

    def relog_checkpoints(self, d, log):
        """What a holder of the log key can do: remove a log's checkpoints and sign one over it as it stands (past
        the writer's refusal of a log it cannot read, round 6 red team L3: the log key's holder needs no writer)."""
        shutil.rmtree(os.path.join(d, "witness", log), ignore_errors=True)
        p = place.Place(d)
        place.Place.checkpoint.__wrapped__(p, F.LOG, logs=[log])

    def approve(self, row_type, data, time, seed=F.OWNER, agent=None, proposal_target=None, previous=None,
                after_row=fmt.GENESIS, lock_row=None, growth_row=None):
        """data (without decision and approval) with a decision object and an Ed25519 approval of it by seed, made
        as the writer makes one with a key file (section 11). agent: the disc's agent value (default the base
        disc's). after_row: the digest of the row it will follow (APR-12); lock_row, for a growth decision, and
        growth_row, for a roles statement (default: the genesis value for both, which a test that needs another
        gives)."""
        return approve(row_type, data, time, seed, agent or self.agent, proposal_target, previous, after_row,
                       lock_row, growth_row)


def approve(row_type, data, time, seed=F.OWNER, agent=None, proposal_target=None, previous=None,
            after_row=fmt.GENESIS, lock_row=None, growth_row=None):
    key = R.LocalKey("ed25519", seed)
    data = {k: v for k, v in data.items() if k not in ("decision", "approval")}
    want = R.expected(row_type, data, previous, proposal_target, after_row=after_row)
    if row_type in ("accept", "decline") and lock_row is None:
        lock_row = fmt.GENESIS
    if row_type == "roles" and growth_row is None:
        growth_row = fmt.GENESIS
    d = R.make_decision(want, agent, time, R.later(time, R.DEFAULT_MINUTES), key=key, reason="declined", line="",
                        lock_row=lock_row, growth_row=growth_row)
    out = dict(data)
    out["decision"], out["approval"] = d, key.approve(A.decision_hash(d))
    return out
