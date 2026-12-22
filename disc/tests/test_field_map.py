# SPDX-License-Identifier: Apache-2.0
"""PREREG D14: every manifest field is mapped to who authorises it, and nothing the owner decides can be changed by
the log key alone.

The test is generated from the discs themselves, not from a hand list: it walks every field of the manifests of an
agent disc (the example agent, which names witnesses) and of a sealed-run disc (the example sealed run, with a
`source` approved into its block), and requires each field to have an entry in fmt.MANIFEST_MAP. So a field added to
the manifest without a map entry fails here. For every field the map gives to the owner (and every field it says is
derived or fixed), a change to it, with the manifest signed again by the log key alone, fails, citing one of the
requirements the map names for it. SPEC.md section 8.3's table must be the map, row for row.
"""
import json
import os
import re
import shutil
import tempfile
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import ed25519, fmt, jcs, note, place

from . import fixture as F
from . import sealed_run_fixture as B
from .test_roles import EX

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def walk(value, path=()):
    """(path, value, is_leaf) for every field below value; a path is a tuple of member names, "[]" for an array
    entry."""
    if isinstance(value, dict):
        if path:
            yield path, value, not value
        for k, v in value.items():
            yield from walk(v, path + (k,))
    elif isinstance(value, list):
        yield path, value, not value
        for v in value:
            yield from walk(v, path + ("[]",))
    else:
        yield path, value, True


def get(m, path, index):
    """The container and key of the field at path, taking entry `index` (a list of indices, one per "[]")."""
    cur, it = m, iter(index)
    for k in path[:-1]:
        cur = cur[next(it)] if k == "[]" else cur[k]
    last = path[-1]
    return cur, (next(it) if last == "[]" else last)


def paths_with_index(value, path=(), index=()):
    if isinstance(value, dict):
        if path:
            yield path, index, value
        for k, v in value.items():
            yield from paths_with_index(v, path + (k,), index)
    elif isinstance(value, list):
        yield path, index, value
        for i, v in enumerate(value):
            yield from paths_with_index(v, path + ("[]",), index + (i,))
    else:
        yield path, index, value


OTHER_KEY = note.b64encode(ed25519.public_key(F.test_seed("field map: another key")))
OTHER_WITNESS = note.Verifier("other-witness.example.invalid", ed25519.public_key(F.test_seed("field map witness")),
                              note.ALG_COSIGNATURE_V1).vkey()


def mutated(path, value):
    """Another value of the field's own type, as a writer that holds only the log key might put there: the other
    profile for `profile`, another valid key for a key, another digest for a digest, a time one second later, and so
    on; a value of the right type, so that the failure is the field's binding, not its form."""
    name = path[-1]
    if path == ("profile",):
        return "sealed-run" if value == "agent" else "agent"
    if path == ("disc",):
        return "another-disc"
    if path == ("format",):
        return "trigpoint-disc/1"
    if path in (("growth", "log"), ("parts", "lock", "ledger"), ("parts", "reflection", "lands_in")):
        return "record"
    if path == ("sealed_run", "operator"):
        return "observer" if value != "observer" else "operator"
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, str):
        if fmt.is_digest(value):
            return value[:-1] + ("0" if value[-1] != "0" else "1")
        if fmt.is_time(value):
            return fmt.format_time(fmt.time_seconds(value) * 1000 + int(value[20:23]) + 1000)
        if "+" in value and value.count("+") >= 2:
            return OTHER_WITNESS
        try:
            if len(note.b64decode(value, canonical=True)) == 32:
                return OTHER_KEY
        except note.NoteError:
            pass
        return value + "x"
    if isinstance(value, dict):
        return {"zz": fmt.digest(b"zz")}
    if isinstance(value, list):
        return ["zz"]
    if value is None:
        return "zz"
    raise AssertionError("no mutation for %r at %r" % (value, name))


class FieldMap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tp-map-")
        cls.agent = place.export_bytes(cls._agent_place())
        m, mem = B.unpack(B.example())
        m["sealed_run"]["source"] = {"tool": "example", "version": 2, "notes": ["kept", "as given"]}
        cls.sealed = B.pack(m, mem)                       # the owner approves the block with its source
        cls.discs = {"agent": (cls.agent, EX.LOG), "sealed-run": (cls.sealed, B.OPERATOR)}
        # the rollover fixture's live disc (cut logs: parts.witness.logs.*.from) and its second archive (the archive
        # block), so that the rc4 fields are mapped and bound too
        from .test_rollover import built
        _, fx = built()
        for name, path in (("rollover live", fx.live), ("archive", fx.archives[1])):
            cls.discs[name] = (place.export_bytes(path), F.LOG)

    @classmethod
    def _agent_place(cls):
        d = os.path.join(cls.tmp, "agent")
        EX.build_place(d, cls.tmp)
        return d

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_both_discs_pass_as_they_are(self):
        for name, (data, _) in self.discs.items():
            with self.subTest(name):
                rep = F.run_check(data)
                self.assertEqual(rep.failures, [], [str(f) for f in rep.failures])

    def test_every_field_is_mapped(self):
        """Every field of both manifests has an entry in the map, and every entry of the map names a field one of
        them holds, so the map is neither short nor stale.
        MUST: MAN-1"""
        hit = set()
        for name, (data, _) in self.discs.items():
            m = jcs.loads(F.entries_of(data)[0][1])
            for path, _, _ in walk(m):
                e = fmt.map_entry(path)
                self.assertIsNotNone(e, "%s: the manifest field %s has no entry in fmt.MANIFEST_MAP" % (
                    name, ".".join(path)))
                hit.add(e[0])
        self.assertEqual(sorted(p for p, _, _ in fmt.MANIFEST_MAP if p not in hit), [])
        for pattern, who, ids in fmt.MANIFEST_MAP:
            self.assertIn(who, fmt.AUTHORITIES, pattern)
            self.assertTrue(ids, pattern)

    def test_no_owner_field_changes_under_the_log_key_alone(self):
        """D14's pass line, generated over the whole map: for every field the map gives to the owner (and every
        derived or fixed field), in both discs, a change to it, with the manifest signed again by the log key alone,
        fails, citing one of the requirements the map names for that field. Fields the map gives to the log key are
        what the daemon assembled; they are not owner decisions.
        MUST: LOCK-3, ROLE-3, ROLE-7, MAN-2, MAN-3, MEM-3, MEM-4, PUB-1, PWIT-1, GROW-4, LOCK-1, PART-1, KEY-1, MAN-1"""
        tried = {"owner": 0, "derived": 0, "fixed": 0}
        for name, (data, log_seed) in self.discs.items():
            m0 = jcs.loads(F.entries_of(data)[0][1])
            for path, index, value in paths_with_index(m0):
                pattern, who, ids = fmt.map_entry(path)
                if who == "log key":
                    continue
                if isinstance(value, (dict, list)) and value:
                    continue                    # a container: its fields are tried one by one
                with self.subTest(disc=name, field=".".join(path), at=index):
                    def mutate(m, path=path, index=index):
                        cont, key = get(m, path, index)
                        cont[key] = mutated(path, cont[key])
                    rep = F.run_check(F.resign_manifest(data, mutate, log_seed))
                    self.assertEqual(rep.result, "fails", "%s %s passed" % (name, ".".join(path)))
                    self.assertTrue(set(ids) & {f.must for f in rep.failures},
                                    "%s %s: wanted one of %s, got %s" % (name, ".".join(path), ids,
                                                                         sorted({f.must for f in rep.failures})))
                    tried[who] += 1
        self.assertGreater(tried["owner"], 20)
        self.assertGreater(tried["derived"], 20)

    def test_the_spec_table_is_the_map(self):
        """SPEC.md section 8.3's table lists every entry of fmt.MANIFEST_MAP, in order, with its authority and its
        requirements, and nothing else."""
        with open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as f:
            spec = f.read()
        sect = re.search(r"\n### 8\.3 Who authorises each field\n(.*?)\n## ", spec, re.S)
        self.assertIsNotNone(sect, "SPEC.md has no section 8.3")
        rows = []
        for line in sect.group(1).splitlines():
            mm = re.fullmatch(r"\| `([^`]+)` \| ([a-z ]+) \| ([A-Z0-9, -]+) \|.*", line)
            if mm:
                rows.append((mm.group(1), mm.group(2), tuple(x.strip() for x in mm.group(3).split(","))))
        self.assertEqual(rows, [(p, w, tuple(i)) for p, w, i in fmt.MANIFEST_MAP])


if __name__ == "__main__":
    unittest.main()
