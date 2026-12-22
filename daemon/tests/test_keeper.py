# SPDX-License-Identifier: Apache-2.0
"""Pass lines 3, 5, 6, 7, 11, 12 and 14 against the keeper and the disc's own checker."""
import os
import shutil
import time
import unittest

from kit import Rig, passkey, tool

from trigpoint_daemon import keeper as K
from trigpoint_disc import fmt, jcs, place


def refusals(rig):
    P = place.Place(rig.place)
    try:
        return [r["data"]["why"] for r in P.rows(K.DAEMON_LOG) if r["type"] == "refused"]
    except place.NotUsable:
        return []


def verify(rig):
    """Pass line 3: export, then verify a copy with the disc's checker alone, with the owner pin."""
    out = os.path.join(rig.dir, "export-%d.disc" % time.time_ns())
    rc, so, se = tool("trigpoint-disc", "export", rig.place, out)
    assert rc == 0, se
    clean = os.path.join(rig.dir, "clean-%d" % time.time_ns())
    os.makedirs(clean)
    shutil.copy(out, clean)
    return tool("trigpoint-verify", "--quiet", os.path.join(clean, os.path.basename(out)), "--owner",
                os.path.join(rig.keys, "owner.vkey"))


class Keeper(unittest.TestCase):
    def setUp(self):
        self.rig = Rig()
        self.addCleanup(shutil.rmtree, self.rig.dir, True)
        self.k = K.Keeper(self.rig.place, self.rig.log_key)

    def approve(self, h, store=None):
        a = self.rig.assert_on(h, store)
        key = self.k.approver_by_credential(K.unb64u(a["cred"])) or self.rig.mac_key
        return K.webauthn_approval(key, a)

    def test_3_and_11_accept_decline_caps_verify_from_the_export(self):
        self.rig.propose("p1", b"Add: the quiet hour is 04:00.\n")
        self.rig.propose("p2", b"Add: read every page twice.\n")
        d, h, _ = self.k.propose("accept", {"id": "p1"})
        self.assertEqual(d["after_sha256"], fmt.digest(self.k.proposal_text("p1")))
        self.k.record(h, self.approve(h), "local page")
        d, h, _ = self.k.propose("decline", {"id": "p2", "reason": "Crosses a line", "line": "No doubling."})
        self.k.record(h, self.approve(h), "local page")
        caps = dict(jcs.loads(place.Place(self.rig.place).read("lock/caps.json")), day_usd=2)
        d, h, _ = self.k.propose("caps", {"caps": caps})
        self.k.record(h, self.approve(h), "local page")
        st = {p["id"]: p["status"] for p in self.k.proposals()}
        self.assertEqual(st, {"p1": "accepted", "p2": "declined"})
        rc, out, err = verify(self.rig)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("consistent", out)

    def test_5_replay_expired_overtaken_are_refused_and_recorded(self):
        self.rig.propose("p1", b"one\n")
        self.rig.propose("p2", b"two\n")
        d, h, _ = self.k.propose("accept", {"id": "p1"})
        a = self.approve(h)
        self.k.record(h, a, "local page")
        with self.assertRaises(K.Refused) as e:
            self.k.record(h, a, "phone")
        self.assertEqual((e.exception.code, e.exception.why), (409, "already-used"))
        # expired
        d, h, _ = self.k.propose("accept", {"id": "p2"})
        self.k.open[h]["expires"] = time.time() - 1
        with self.assertRaises(K.Refused) as e:
            self.k.record(h, self.approve(h), "local page")
        self.assertEqual(e.exception.code, 410)
        # overtaken: another growth row lands first
        d, h, _ = self.k.propose("accept", {"id": "p2"})
        a = self.approve(h)
        self.rig.propose("p3", b"three\n")
        with self.assertRaises(K.Refused) as e:
            self.k.record(h, a, "phone")
        self.assertEqual(e.exception.why, "overtaken")
        self.assertEqual(refusals(self.rig), ["already-used", "expired", "overtaken"])
        growth = [r["type"] for r in place.Place(self.rig.place).rows("growth")]
        self.assertEqual(growth.count("accept"), 1)
        self.k.flush()                                    # refusals are signed with the next write or within seconds
        self.assertEqual(verify(self.rig)[0], 0)

    def test_6_a_key_the_roles_do_not_name_is_refused(self):
        self.rig.propose("p1", b"one\n")
        d, h, _ = self.k.propose("accept", {"id": "p1"})
        stranger = os.path.join(self.rig.dir, "stranger.json")
        skey = passkey(stranger)
        a = self.rig.assert_on(h, stranger)
        with self.assertRaises(K.Refused) as e:
            self.k.record(h, K.webauthn_approval(skey, a), "phone")
        self.assertEqual(e.exception.why, "not-an-approver")
        # a forged approval naming the Mac's key, signed by the stranger's
        with self.assertRaises(K.Refused) as e:
            self.k.record(h, K.webauthn_approval(self.rig.mac_key, a), "phone")
        self.assertEqual(e.exception.why, "does-not-hold")
        self.assertEqual(refusals(self.rig), ["not-an-approver", "does-not-hold"])
        self.assertEqual([r["type"] for r in place.Place(self.rig.place).rows("growth")], ["propose"])

    def test_7_pause_needs_nothing_lift_needs_an_approval(self):
        self.k.pause("the owner", "local page", "Paused by hand")
        self.assertTrue(self.k.latch()["paused"])
        d, h = self.k.lift_object()
        stranger = os.path.join(self.rig.dir, "stranger.json")
        skey = passkey(stranger)
        with self.assertRaises(K.Refused):
            self.k.lift(h, K.webauthn_approval(skey, self.rig.assert_on(h, stranger)), "phone")
        self.assertTrue(self.k.latch()["paused"])
        d, h = self.k.lift_object()          # the refusal row moved the daemon log on: a new lift object
        self.k.lift(h, self.approve(h), "local page")
        self.assertFalse(self.k.latch()["paused"])
        self.assertEqual(K.check_lifts(self.rig.place), [(2, None)])
        # a lift row changed after the fact does not hold
        P = place.Place(self.rig.place)
        data = P.read("logs/daemon.jsonl")
        bad = data.replace(b'"target":"latch"', b'"target":"lotch"')
        with open(os.path.join(self.rig.place, "logs", "daemon.jsonl"), "wb") as f:
            f.write(bad)
        self.assertNotEqual(K.check_lifts(self.rig.place)[0][1], None)
        # and the disc no longer verifies either: every reason, WIT-3 among them, read from the full report in its
        # one stable form (--json: the same before and after the disc's answer-first output, 13d0abc)
        rc, out, err = tool("trigpoint-verify", "--json", self.rig.place)
        self.assertNotEqual(rc, 0)
        self.assertIn("WIT-3", out + err)

    def test_14_the_daemon_refuses_an_owner_key(self):
        with self.assertRaises(K.Refused) as e:
            K.Keeper(self.rig.place, self.rig.owner_key)
        self.assertEqual(e.exception.why, "owner-key-refused")

    def test_14_a_new_approver_needs_the_owner_key_elsewhere(self):
        import json
        self.rig.propose("p1", b"one\n")
        phone = os.path.join(self.rig.dir, "phone.json")
        pkey = passkey(phone, origin="https://app.example.invalid", rp="app.example.invalid")
        d, h, _ = self.k.propose("accept", {"id": "p1"})
        a = self.rig.assert_on(h, phone, origin="https://app.example.invalid", rp="app.example.invalid")
        with self.assertRaises(K.Refused) as e:                  # paired, not yet an approver
            self.k.record(h, K.webauthn_approval(pkey, a), "phone")
        self.assertEqual(e.exception.why, "not-an-approver")
        # the owner approves the roles change on the owner's own machine, with the disc's own tool
        rd, rh, signers = self.k.roles_change(add=[pkey])
        f = os.path.join(self.rig.keys, "roles.decision.json")
        with open(f, "w") as fh:
            json.dump(self.k.decision_file(rh), fh)
        out = os.path.join(self.rig.keys, "roles.approval.json")
        rc, so, se = tool("trigpoint-disc", "approve", f, "--key", self.rig.owner_key, "--out", out)
        self.assertEqual(rc, 0, se)
        with open(out) as fh:
            given = json.load(fh)
        self.k.record(rh, given["approval"], "cli")
        # the Mac passkey cannot approve a roles change: it is an approver, not an owner
        rd2, rh2, _ = self.k.roles_change(remove=[pkey.id])
        with self.assertRaises(K.Refused):
            self.k.record(rh2, K.webauthn_approval(self.rig.mac_key, self.rig.assert_on(rh2)), "local page")
        d, h, _ = self.k.propose("accept", {"id": "p1"})
        a = self.rig.assert_on(h, phone, origin="https://app.example.invalid", rp="app.example.invalid")
        self.k.record(h, K.webauthn_approval(pkey, a), "phone")
        self.assertEqual(verify(self.rig)[0], 0)

    def test_14_the_owner_key_is_refused_by_its_name_before_any_key_is_read(self):
        from trigpoint_disc import note
        real = note.Signer.from_skey
        seen = []
        note.Signer.from_skey = classmethod(lambda cls, t: seen.append("decoded") or real.__func__(cls, t))
        try:
            with self.assertRaises(K.Refused) as e:
                K.Keeper(self.rig.place, self.rig.owner_key)
        finally:
            note.Signer.from_skey = real
        self.assertEqual(e.exception.why, "owner-key-refused")
        self.assertEqual(seen, [])
        from trigpoint_daemon import cli
        import io
        import contextlib
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cli.main(["owner-approval", self.rig.owner_key, "--state", self.rig.dir])
        self.assertEqual(rc, 2)
        self.assertIn("key file", err.getvalue())

    def test_5_replay_after_a_restart_is_already_used(self):
        self.rig.propose("p1", b"one\n")
        d, h, _ = self.k.propose("accept", {"id": "p1"})
        a = self.approve(h)
        self.k.record(h, a, "local page")
        k2 = K.Keeper(self.rig.place, self.rig.log_key)            # a restart: nothing in memory
        with self.assertRaises(K.Refused) as e:
            k2.record(h, a, "phone")
        self.assertEqual(e.exception.why, "already-used")

    def test_12_overtaken_by_a_roles_row_is_overtaken(self):
        import json
        self.rig.propose("p1", b"one\n")
        d, h, _ = self.k.propose("accept", {"id": "p1"})
        a = self.approve(h)
        rd, rh, _ = self.k.roles_change(add=[passkey(os.path.join(self.rig.dir, "x.json"))])
        f = os.path.join(self.rig.keys, "r.json")
        with open(f, "w") as fh:
            json.dump(self.k.decision_file(rh), fh)
        rc, so, se = tool("trigpoint-disc", "approve", f, "--key", self.rig.owner_key, "--out", f + ".out")
        with open(f + ".out") as fh:
            self.k.record(rh, json.load(fh)["approval"], "cli")
        with self.assertRaises(K.Refused) as e:
            self.k.record(h, a, "phone")
        self.assertEqual(e.exception.why, "overtaken")

    def test_6_a_removed_approver_and_the_owner_key_as_approver_are_refused(self):
        import json
        from trigpoint_disc import roles as R
        self.rig.propose("p1", b"one\n")
        d, h, _ = self.k.propose("accept", {"id": "p1"})
        # the owner key, where an approver is needed (the owner is an approver only if the roles say so)
        rd, rh, _ = self.k.roles_change(remove=[R.Key("ed25519", R.LocalKey.from_file(self.rig.owner_key).public).id])
        f = os.path.join(self.rig.keys, "r.json")
        with open(f, "w") as fh:
            json.dump(self.k.decision_file(rh), fh)
        tool("trigpoint-disc", "approve", f, "--key", self.rig.owner_key, "--out", f + ".out")
        with open(f + ".out") as fh:
            self.k.record(rh, json.load(fh)["approval"], "cli")
        d, h, _ = self.k.propose("accept", {"id": "p1"})
        # the disc's tool won't make this approval, so it is made by hand with the owner key (reader L2): a true
        # signature by a key the roles don't name as an approver, refused and recorded
        appr = R.LocalKey.from_file(self.rig.owner_key).approve(bytes.fromhex(h))
        with self.assertRaises(K.Refused) as e:
            self.k.record(h, appr, "cli")
        self.assertEqual(e.exception.why, "not-an-approver")
        self.assertEqual([r["data"]["why"] for r in self.k.rows("daemon") if r["type"] == "refused"][-1],
                         "not-an-approver")
        # the Mac passkey removed: refused after its removal is recorded
        rd, rh, _ = self.k.roles_change(remove=[self.rig.mac_key.id], add=[passkey(os.path.join(self.rig.dir, "y.json"))])
        with open(f, "w") as fh:
            json.dump(self.k.decision_file(rh), fh)
        tool("trigpoint-disc", "approve", f, "--key", self.rig.owner_key, "--out", f + ".out2")
        with open(f + ".out2") as fh:
            self.k.record(rh, json.load(fh)["approval"], "cli")
        d, h, _ = self.k.propose("accept", {"id": "p1"})
        with self.assertRaises(K.Refused) as e:
            self.k.record(h, K.webauthn_approval(self.rig.mac_key, self.rig.assert_on(h)), "local page")
        self.assertEqual(e.exception.why, "not-an-approver")
        self.assertIn("not-an-approver", refusals(self.rig))

    def test_7_check_lifts_reads_the_export(self):
        self.k.pause("the owner", "cli", "x")
        d, h = self.k.lift_object()
        self.k.lift(h, self.approve(h), "local page")
        out = os.path.join(self.rig.dir, "e.disc")
        self.assertEqual(tool("trigpoint-disc", "export", self.rig.place, out)[0], 0)
        self.assertEqual(K.check_lifts(out), [(1, None)])


if __name__ == "__main__":
    unittest.main()
