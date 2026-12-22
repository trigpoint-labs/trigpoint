# SPDX-License-Identifier: Apache-2.0
"""The reservation for ML-DSA-44 witnesses (SPEC.md PWIT-2, NOTE-2; owner's decision of 8 December 2026): a disc may
name a witness whose key is of type 0x06, which this version neither trusts nor counts, and says so."""
import hashlib
import json
import os
import shutil
import struct
import tempfile
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import fmt, note, place, rollover, verify, witness

from . import fixture as F

PK = hashlib.shake_256(b"a test ML-DSA-44 public key: random bytes, no one holds its private key").digest(1312)


def mldsa(name="pq-witness.example.invalid", public=PK):
    return note.UncheckedWitnessKey(name, public)


def mldsa_line(key, text, ts=1764600000):
    """A cosignature line in the form of an ML-DSA-44 cosignature by key (key ID, 8-byte timestamp, 2420 bytes): no
    real signature, which this version never checks."""
    sig = hashlib.shake_256(text + key.public).digest(2420)
    return ("— %s %s\n" % (key.name, note.b64encode(key.key_id + struct.pack(">Q", ts) + sig))).encode()


def vkey_of(name, raw, kid=None):
    kid = kid or note.key_id(name, raw[0], raw[1:]).hex()
    return "%s+%s+%s" % (name, kid, note.b64encode(raw))


class MLDSAReserve(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-mldsa-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def disc(self, tag, named, lines=(), cosign=True):
        """A disc that names the witnesses `named`, its checkpoints carrying a cosignature line of each key in
        `lines` (ML-DSA-44 keys), signed."""
        d = os.path.join(self.tmp, tag)
        F.build(d, record_rows=6, every=3, cosign=cosign)
        place.Place(d).change_witnesses(named, F.OWNER, F.t(10 ** 8))
        place.Place(d).checkpoint(F.LOG)
        p = place.Place(d)
        for key in lines:
            for log in p.logs():
                for s in p.checkpoint_sizes(log):
                    text, _ = note.parse_note(p.read(fmt.checkpoint_path(log, s)))
                    place.Place(d).add_cosignature(log, s, mldsa_line(key, text))
        place.Place(d).sign(F.LOG)
        return d

    def reports(self, d, pins):
        rep = verify.run(d, None, pins)
        return rep, json.loads(verify.display(rep, "json", d)), verify.display(rep, "full", d), \
            verify.display(rep, "quiet", d)

    def test_named_with_and_without_its_lines(self):
        """A disc naming an ML-DSA-44 witness beside an Ed25519 one reads with the result word and log statuses of
        the same disc naming the Ed25519 one alone, with or without cosignature lines from the ML-DSA-44 key, with
        or without pins; every display names it as a witness of a kind this version does not check.
        MUST: PWIT-2, NOTE-2"""
        k = mldsa()
        plain = self.disc("plain", [F.witness_vkey()])
        for tag, lines in (("named", ()), ("named-lines", (k,))):
            d = self.disc(tag, [F.witness_vkey(), k.vkey()], lines)
            for pins in ([], [F.witness_vkey()]):
                rep, js, full, quiet = self.reports(d, pins)
                base, bjs, bfull, bquiet = self.reports(plain, pins)
                self.assertEqual(rep.failures, [])
                self.assertEqual(rep.result, base.result)
                self.assertEqual(js["logs"], bjs["logs"])
                self.assertEqual(js["witnesses_not_checked"], [{
                    "name": k.name, "key_id": k.key_id.hex(), "kind": "ml-dsa-44", "key": k.vkey(),
                    "note": "witness kind not checked by this version"}])
                self.assertNotIn("witnesses_not_checked", bjs)
                want = "witness: %s+%s (ML-DSA-44, type 0x06, named by the disc): witness kind not checked by this " \
                       "version" % (k.name, k.key_id.hex())
                self.assertIn(want, full)
                self.assertNotIn("witness kind not checked", bfull)
                if not rep.failures and not rep.diverged:
                    self.assertIn(want, quiet)

    def test_its_cosignature_never_counts(self):
        """A disc whose only cosignatures are lines of an ML-DSA-44 key reads as the same disc with none: no log is
        witnessed and none has a newest cosigned checkpoint, with no pin or with the Ed25519 witness pinned (even
        when the ML-DSA-44 key has the Ed25519 witness's very name). An ML-DSA-44 key cannot be pinned: --witness
        refuses it, saying why. MUST: PWIT-2, NOTE-2, WIT-5"""
        k = mldsa(F.WITNESS_NAME)
        bare = self.disc("bare", [k.vkey()], (), cosign=False)
        lined = self.disc("lined", [k.vkey()], (k,), cosign=False)
        for pins in ([], [F.witness_vkey()]):
            a, ajs, _, _ = self.reports(lined, pins)
            b, bjs, _, _ = self.reports(bare, pins)
            self.assertEqual((a.result, a.failures), (b.result, b.failures))
            self.assertEqual(ajs["logs"], bjs["logs"])
            self.assertTrue(all(i["newest_cosigned"] is None for i in ajs["logs"].values()))
            self.assertNotIn(a.result, ("witnessed",))
        with self.assertRaises(checker.UsageError) as cm:
            verify.run(lined, None, [k.vkey()])
        self.assertIn("witness kind not checked by this version", str(cm.exception))

    def test_a_malformed_key_of_type_0x06_still_fails(self):
        """A type 0x06 entry that is not well formed (a key of 1311 or 1313 bytes, a key ID that does not match, a
        bad name, base64 that is not canonical) fails PWIT-2 in the manifest, and a writer refuses to name it.
        MUST: PWIT-2, NOTE-2"""
        name = "pq-witness.example.invalid"
        good = bytes([0x06]) + PK
        bad = [vkey_of(name, good[:-1]), vkey_of(name, good + b"\0"), vkey_of(name, good, kid="00000000"),
               vkey_of("bad name", good), vkey_of(name, bytes([0x05]) + PK)]
        b64 = note.b64encode(good)
        bad.append("%s+%s+%s" % (name, note.key_id(name, 6, PK).hex(), b64[:-1] + chr(ord(b64[-1]) ^ 1)))
        d = self.disc("base", [F.witness_vkey()])
        export = place.export_bytes(d)
        for v in bad:
            with self.subTest(v[-12:]):
                with self.assertRaises(place.DiscError):
                    place.Place(d).change_witnesses([v], F.OWNER, F.t(10 ** 8 + 1))
                data = F.resign_manifest(export, lambda m: m["parts"]["witness"].update(witnesses=[v]))
                rep = F.run_check(data)
                self.assertIn("PWIT-2", [f.must for f in rep.failures])
                self.assertEqual(rep.witnesses_not_checked, [])
        self.assertIsInstance(note.witness_key(vkey_of(name, good)), note.UncheckedWitnessKey)

    def test_the_witness_tool_and_the_offload(self):
        """trigpoint-witness trust --disc accepts a disc that names an ML-DSA-44 witness (it takes the log key, as
        for any disc), and holds no such key as its own (its keys are type 0x04); an offload asks no cosignature of
        a named ML-DSA-44 witness, and still asks one of every named Ed25519 witness. MUST: PWIT-2, OFF-4"""
        k = mldsa()
        d = self.disc("named", [F.witness_vkey(), k.vkey()])
        pairs = witness.disc_origins(d)
        self.assertEqual(sorted(o for o, _ in pairs), sorted(fmt.origin("example-disc", log)
                                                              for log in place.Place(d).logs()))
        with self.assertRaises(note.NoteError):
            note.Verifier.from_vkey(k.vkey())          # never a key the witness signs or trusts with
        p = place.Place(d)
        text, sigs = note.parse_note(p.read(fmt.checkpoint_path("record", 3)))
        p.settings["witnesses"] = [k.vkey()]
        rollover._cosigned_by_named(p, text, [], "the cut")             # nothing asked of the ML-DSA-44 witness
        p.settings["witnesses"] = [k.vkey(), F.witness_vkey()]
        with self.assertRaises(place.DiscError) as cm:
            rollover._cosigned_by_named(p, text, [], "the cut")
        self.assertIn("OFF-4", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
