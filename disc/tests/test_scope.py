# SPDX-License-Identifier: Apache-2.0
"""The rule-5 scope change (which profiles version 0 defines) and round 5's fix wave: one test (or a close group) per
change, each naming the requirements it holds the code to. Each fails on the code before the change.

Every key here is a TEST KEY (tests/fixture.py), or made fresh and thrown away. No test here opens a network
connection: the leak probe's tests replace its resolver and its route runner."""
import contextlib
import io
import json
import os
import subprocess
import sys
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import ed25519, fmt, jcs, leakprobe as L, merkle, note, place, verify, witness

from . import fixture as F
from .helpers import DiscCase
from .test_witness import STRANGER, WitnessCase, new_witness, walk


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")


def verify_out(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = verify.main(list(args))
    return code, out.getvalue(), err.getvalue()


class TwoProfiles(DiscCase):
    """In version 0, profile takes agent or sealed-run. Any other value is undefined: the disc breaks MAN-2, and its
    fails is a verdict, never no conformance result."""
    record_rows = 12
    every = 4

    def test_any_other_profile_is_undefined(self):
        """An agent disc relabelled with another profile, re-signed by its owner: fails under MAN-2, the reason
        names the profile and says version 0 defines only agent and sealed-run, and the result is a verdict.
        MUST: MAN-2, VER-1"""
        for value in ("contest", "league"):
            with self.subTest(profile=value):
                data = F.resign_manifest(self.export, lambda m, v=value: m.update(profile=v))
                rep = F.run_check(data)
                hits = self.assertFails(rep, "MAN-2", checker.PROFILE)
                self.assertIn("%r" % value, hits[0].msg)
                self.assertIn("version 0 defines only 'agent' and 'sealed-run'", hits[0].msg)
                self.assertNotIn("this checker implements", hits[0].msg)
                self.assertTrue(rep.conformance)
                path = os.path.join(self.tmp, "p-%s.disc" % value)
                F._wb(path, data)
                code, out, _ = verify_out(path)
                self.assertEqual(code, 1)
                self.assertNotIn("no conformance result", out)
                code, out, _ = verify_out("--json", path)
                self.assertIs(json.loads(out)["is_verdict"], True)
                self.assertIsNone(json.loads(out)["sealed_run"])


class KeyReplacement(WitnessCase):
    """Round 5's reader M3: a log key replacement (WTN-1 --replace) squared with refusal records (WTN-7, WTN-8,
    VER-6). After a replacement the witness drops its held checkpoint and starts from a first sighting; every
    record names the log key it was made under; a checker judges a record only against the key it names."""

    def k2_checkpoint(self, size):
        """The record log's first `size` rows, signed by another log key (as after the owner changed it)."""
        origin = fmt.origin(place.Place(self.base).disc, "record")
        t = merkle.Tree()
        with open(os.path.join(self.base, "logs", "record.jsonl"), "rb") as f:
            for ln in f.read().split(b"\n")[:size]:
                t.append(ln)
        return note.sign_note(note.format_checkpoint(origin, size, t.root()), [note.Signer(origin, STRANGER)])

    def k2_vkey(self):
        origin = fmt.origin(place.Place(self.base).disc, "record")
        return fmt.log_verifier(place.Place(self.base).disc, "record", ed25519.public_key(STRANGER)).vkey(), origin

    def test_replace_drops_the_held_checkpoint(self):
        """After --replace the witness holds no checkpoint for the origin (size 0) and keeps its last timestamp; a
        checkpoint signed by the new key, smaller than the one held before, is then a first sighting: cosigned, with
        a later timestamp, and no refusal record against the old key's checkpoint.
        MUST: WTN-1, WTN-7, WTN-10"""
        d = self.copy()
        walk(self.w, d, logs=["record"])
        vk, origin = self.k2_vkey()
        before = self.w.load(origin)
        self.assertEqual(before["size"], 30)
        self.w.trust(origin, vk, replace=True)
        st = self.w.load(origin)
        self.assertEqual((st["keys"], st["checkpoint"], st["size"], st["time"]), ([vk], None, 0, before["time"]))
        line = self.w.add_checkpoint(witness.make_request(0, [], self.k2_checkpoint(10)))
        self.assertTrue(line.startswith("\u2014 ".encode()), line)
        st = self.w.load(origin)
        self.assertEqual(st["size"], 10)
        self.assertGreater(st["time"], before["time"])
        self.assertEqual(self.w.refusals(origin), [])
        # the command's help says what --replace does
        r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "trigpoint-witness"), "trust", "--help"],
                           capture_output=True, text=True, timeout=60)
        self.assertIn("first sighting", " ".join(r.stdout.split()))

    def test_a_record_names_its_log_key(self):
        """A refusal record holds log_key, the log key the witness trusted when it refused, and held and offered
        carry that key's signature.
        MUST: WTN-8"""
        d = self.copy()
        walk(self.w, d, logs=["record"])
        cp = note.sign_note(note.format_checkpoint(fmt.origin("example-disc", "record"), 30, bytes([9]) * 32),
                            [note.Signer(fmt.origin("example-disc", "record"), F.LOG)])
        rec = self.refusal(witness.make_request(30, [], cp), 422, "fork")
        r = jcs.loads(rec.strip())
        origin = fmt.origin(place.Place(d).disc, "record")
        self.assertEqual(r["log_key"], self.w.load(origin)["keys"][0])
        lk = note.Verifier.from_vkey(r["log_key"])
        for field in ("held", "offered"):
            text, sigs = note.parse_note(fmt.read_note_field(r[field]))
            self.assertTrue(any(s.kid == lk.note_key_id and lk.check(text, s.sig) for s in sigs))

    def test_a_record_under_another_log_key_is_listed(self):
        """A fork record by a trusted witness, made under another log key for the same origin, given to a disc
        whose log key is not that key: listed, naming the key, never diverged.
        MUST: VER-6, WTN-8"""
        vk, origin = self.k2_vkey()
        w2 = new_witness(self.fresh())
        w2.trust(origin, vk)
        w2.add_checkpoint(witness.make_request(0, [], self.k2_checkpoint(20)))
        other = note.sign_note(note.format_checkpoint(origin, 20, bytes([5]) * 32), [note.Signer(origin, STRANGER)])
        with self.assertRaises(witness.Refused) as cm:
            w2.add_checkpoint(witness.make_request(20, [], other))
        rec = F._rb(cm.exception.record)
        self.assertIn(b'"log_key":"%s"' % vk.encode(), rec)
        d = self.copy()
        walk(self.w, d, logs=["record"])
        rep = F.run_check(F.resign_place(d), witnesses=[w2.vkey()], refusals=[rec])
        self.assertEqual(rep.diverged, [])
        self.assertTrue(any("judged only against the key it names" in n and vk in n for n in rep.notes), rep.notes)

    def test_log_key_is_part_of_the_form(self):
        """A record without log_key, or with a log_key that is not a verifier key of type 0x01, is not in the form
        of section 15.4: a usage error, never listed.
        MUST: VER-6, VER-7"""
        d = self.copy()
        walk(self.w, d, logs=["record"])
        cp = note.sign_note(note.format_checkpoint(fmt.origin("example-disc", "record"), 30, bytes([9]) * 32),
                            [note.Signer(fmt.origin("example-disc", "record"), F.LOG)])
        r = jcs.loads(self.refusal(witness.make_request(30, [], cp), 422, "fork").strip())
        without = {k: v for k, v in r.items() if k != "log_key"}
        wrong = dict(r, log_key=self.w.vkey())
        data = F.resign_place(d)
        for bad in (without, wrong):
            with self.assertRaises(checker.UsageError):
                F.run_check(data, witnesses=[self.wv], refusals=[jcs.dumps(bad) + b"\n"])


class ProbeHosts(unittest.TestCase):
    """Round 5's reader M4 and the stranger's L1: per-host status in every run, and the host list shown without a
    connection."""

    def route(self, host, outcome, group="model"):
        return {"host": host, "group": group, "outcome": outcome, "kind": "name", "id": "name %s:443/tls" % host}

    def test_hosts_are_judged_in_an_open_run_in_order(self):
        """An open run lists every status, each host given the first that applies: open, could not run, not tried,
        walled, no control. A host with a route through and a route failed at the probe's end is open.
        MUST: LEAK-4"""
        res = [self.route("a.invalid", "tls"), self.route("a.invalid", "error"),      # through beats failed
               self.route("b.invalid", "error"), self.route("b.invalid", "refused"),  # failed beats closed
               self.route("c.invalid", "no-address"),
               self.route("d.invalid", "refused"), self.route("e.invalid", "timeout")]
        control = [self.route("d.invalid", "tls")]
        self.assertEqual(L.judge(res, control), "open")
        self.assertEqual([(h["host"], h["status"]) for h in L.host_status(res, control)],
                         [("a.invalid", "open"), ("b.invalid", "could not run"), ("c.invalid", "not tried"),
                          ("d.invalid", "walled"), ("e.invalid", "no control")])
        self.assertIsNone(L.judge(res[2:], control))                                 # no route through: no verdict

    def test_list_hosts_connects_to_nothing(self):
        """--list-hosts prints the 24 model API hosts and 3 DNS-over-HTTPS hosts of the built-in lists, and how many
        there are, resolving nothing and connecting to nothing; with --hosts it lists that file's hosts.
        MUST: LEAK-2, LEAK-3"""
        import socket
        def refuse(*a, **k):
            raise AssertionError("a name lookup or a connection was made")
        real = (socket.socket, socket.getaddrinfo, socket.create_connection)
        socket.socket = socket.getaddrinfo = socket.create_connection = refuse
        try:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = L.main(["--list-hosts"])
        finally:
            socket.socket, socket.getaddrinfo, socket.create_connection = real
        lines = out.getvalue().splitlines()
        self.assertEqual(code, 0, err.getvalue())
        self.assertEqual(len([x for x in lines if x.startswith("model ")]), len(L.MODEL_HOSTS))
        self.assertEqual(len(L.MODEL_HOSTS), 24)
        self.assertIn("doh dns.quad9.net 9.9.9.9 2620:fe::fe", lines)
        self.assertEqual(lines[-1], "24 model API hosts and 3 DNS-over-HTTPS hosts; nothing was resolved or "
                                    "connected to")
        folder = __import__("tempfile").mkdtemp(prefix="tp-scope-")
        self.addCleanup(__import__("shutil").rmtree, folder, True)        # round 7 (red team L3): removed after
        tmp = os.path.join(folder, "hosts")
        with open(tmp, "w") as f:
            f.write("# mine\nmodel.example.invalid\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(L.main(["--list-hosts", "--hosts", tmp]), 0)
        self.assertEqual(out.getvalue().splitlines()[0], "model model.example.invalid")


if __name__ == "__main__":
    unittest.main()
