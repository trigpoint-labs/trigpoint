# SPDX-License-Identifier: Apache-2.0
"""Pass lines 4, 8, 9 (the phone's side), 12 and 14 (the phone), through the relay, with no browser."""
import json
import os
import urllib.parse
import shutil
import time
import unittest

from kit import ORIGIN, Rig, soft, tool

from trigpoint_daemon import tpcrypto as C
from trigpoint_daemon.core import Daemon, Refused
from trigpoint_daemon.relay_local import Mailbox, mailbox_id
from trigpoint_disc import approval as A

MARKER = "PLANTED-MARKER-7731"


def K_mailbox(D, d):
    return Mailbox(D.relay, C.unb64u(d["inbox_seed"])).id


class Phone(unittest.TestCase):
    def setUp(self):
        self.rig = Rig()
        self.addCleanup(shutil.rmtree, self.rig.dir, True)
        self.rig.propose("p1", ("Add: %s check the dates.\n" % MARKER).encode())
        self.D = Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"), origin=ORIGIN)
        self.addCleanup(setattr, self.D, "_stop", True)
        self.store = os.path.join(self.rig.dir, "phone.json")
        self.daemon_box = None

    def phone_msg(self, msg, edsk):
        """What the phone page sends: the message, with a time and a nonce, signed with the phone's own key."""
        m = json.dumps(dict(msg, ts=int(time.time()), nonce=C.b64u(os.urandom(12))))
        return {"m": m, "sig": C.b64u(C.ed25519_sign(edsk, b"trigpoint-phone-v1\n" + m.encode()))}

    def pair(self, commit_ok=True):
        st = self.D.pair_start()
        frag = dict(urllib.parse.parse_qsl(st["url"].split("#")[1]))
        self.daemon_box = frag["m"]
        dx, commit = C.unb64u(frag["k"]), C.unb64u(frag["c"])
        psk, ppk = C.x25519_keypair()
        self.edsk = os.urandom(32)
        ped = C.ed25519_public(self.edsk)
        mb = Mailbox(self.D.relay, self.edsk)
        np_ = os.urandom(16)
        chal = C.sha256(b"trigpoint-pair" + dx + ppk + np_ + (commit if commit_ok else b"x" * 32))
        cred = soft("create", self.store, challenge=C.b64u(chal))
        hello = {"type": "pair.hello", "x25519": C.b64u(ppk), "ed25519": C.b64u(ped), "np": C.b64u(np_),
                 "mailbox": mb.id, "attestationObject": cred["attestationObject"],
                 "clientDataJSON": cred["clientDataJSON"], "name": "Test phone"}
        self.D.relay.drop(frag["m"], json.dumps(C.seal(dx, json.dumps(self.phone_msg(hello, self.edsk)).encode())).encode())
        for _ in range(60):
            if self.D.pair_status(st["pairing"])["state"] in ("code", "failed"):
                break
            time.sleep(0.2)
        if not commit_ok:
            return st, None
        rev, _ = self.inbox(mb, psk, lambda m: m["type"] == "pair.reveal")
        nd = C.unb64u(rev["nd"])
        self.assertEqual(C.sha256(b"trigpoint-commit" + dx + nd), commit)          # the phone checks the reveal
        self.assertEqual(self.D.pair_status(st["pairing"])["code"], Daemon.six_digits(dx, ppk, nd, np_))
        out = self.D.pair_confirm(st["pairing"], True)
        return mb, psk, dx, out

    def inbox(self, mb, psk, want, timeout=10):
        end = time.time() + timeout
        seen = []
        while time.time() < end:
            code, items = mb.collect()
            for it in items:
                outer = json.loads(C.open_envelope(psk, it["env"]))
                # what the phone checks: signed by the key of the mailbox the QR named
                pub = C.unb64u(outer["pub"])
                self.assertTrue(C.ed25519_verify(pub, b"trigpoint-daemon-v1\n" + outer["m"].encode(),
                                                 C.unb64u(outer["sig"])))
                if self.daemon_box:
                    self.assertEqual(mailbox_id(pub), self.daemon_box)
                m = json.loads(outer["m"])
                seen.append(m)
                if want(m):
                    return m, seen
            time.sleep(0.2)
        self.fail("no such message: %s" % [m.get("type") for m in seen])

    def send(self, dx, msg, signer=None):
        """What the phone does: sign, seal to the daemon's key from the QR, drop into the daemon's mailbox."""
        box = K_mailbox(self.D, self.D.S["devices"][-1])
        body = self.phone_msg(msg, signer or self.edsk)
        self.D.relay.drop(box, json.dumps(C.seal(dx, json.dumps(body).encode())).encode())

    def owner_adds_pending(self):
        for pid in list(self.D.S["pending"]):
            f = os.path.join(self.rig.keys, "%s.json" % pid)
            with open(f, "w") as fh:
                json.dump(self.D.pending_decision(pid), fh)
            rc, so, se = tool("trigpoint-disc", "approve", f, "--key", self.rig.owner_key, "--out", f + ".out")
            self.assertEqual(rc, 0, se)
            with open(f + ".out") as fh:
                self.D.record_owner_approval(json.load(fh))

    def test_8_a_swapped_qr_fails_the_code(self):
        """Someone swaps the QR for their own and sits between: the phone pairs with them, and they pair with the
        daemon with a passkey of their own, every challenge made right. The six digits differ, because each side's
        random value was fixed (committed) before the other side's was seen, so they can't be made to match except
        by a one-in-a-million guess; the owner says they don't match, and nothing is paired (reader L3)."""
        st = self.D.pair_start()
        frag = dict(urllib.parse.parse_qsl(st["url"].split("#")[1]))
        dx, dcommit = C.unb64u(frag["k"]), C.unb64u(frag["c"])
        # the swapped QR: the attacker's key and commitment
        msk, mx = C.x25519_keypair()
        nd_m = os.urandom(16)
        mcommit = C.sha256(b"trigpoint-commit" + mx + nd_m)
        # the phone, scanning the swapped QR, sends its hello to the attacker (its value np fixed now)
        _, px = C.x25519_keypair()
        np_ = os.urandom(16)
        soft("create", self.store, challenge=C.b64u(C.sha256(b"trigpoint-pair" + mx + px + np_ + mcommit)))
        # the attacker pairs with the daemon as a phone: its own keys, a right challenge, its own passkey
        asto = os.path.join(self.rig.dir, "attacker.json")
        aed = os.urandom(32)
        amb = Mailbox(self.D.relay, aed)
        _, ax = C.x25519_keypair()
        anp = os.urandom(16)
        cred = soft("create", asto, challenge=C.b64u(C.sha256(b"trigpoint-pair" + dx + ax + anp + dcommit)))
        hello = {"type": "pair.hello", "x25519": C.b64u(ax), "ed25519": C.b64u(C.ed25519_public(aed)),
                 "np": C.b64u(anp), "mailbox": amb.id, "attestationObject": cred["attestationObject"],
                 "clientDataJSON": cred["clientDataJSON"], "name": "Test phone"}
        self.D.relay.drop(frag["m"], json.dumps(C.seal(dx, json.dumps(self.phone_msg(hello, aed)).encode())).encode())
        for _ in range(60):
            if self.D.pair_status(st["pairing"])["state"] == "code":
                break
            time.sleep(0.2)
        daemon_code = self.D.pair_status(st["pairing"])["code"]
        self.assertIsNotNone(daemon_code)
        # only now does the daemon reveal its value; the attacker has already sent its own, and had to commit to
        # nd_m before the phone's np was seen
        phone_code = Daemon.six_digits(mx, px, nd_m, np_)
        self.assertNotEqual(phone_code, daemon_code)
        self.D.pair_confirm(st["pairing"], False)
        self.assertEqual(self.D.pair_status(st["pairing"])["state"], "failed")
        self.assertEqual(self.D.S["devices"], [])
        self.assertEqual(self.D.S["pending"], {})
        self.assertEqual([r["data"]["why"] for r in self.D.k.rows("daemon") if r["type"] == "refused"],
                         ["pair-code-mismatch"])

    def test_8_a_hello_made_over_another_commitment_is_skipped(self):
        # a hello whose passkey was made over another commitment never gets a code, and the daemon reveals nothing
        # to it; the pairing goes on waiting for the real phone (RT-L6)
        st, _ = self.pair(commit_ok=False)
        self.assertEqual(self.D.pair_status(st["pairing"])["state"], "waiting")
        self.assertEqual(self.D.junk.get("pairing:" + st["pairing"]), 1)

    def test_l5_only_the_paired_phone_speaks_as_itself(self):
        mb, psk, dx, out = self.pair()
        self.send(dx, {"type": "latch.pause"}, signer=os.urandom(32))      # someone who saw the QR
        time.sleep(1.5)
        self.assertFalse(self.D.k.latch()["paused"])
        self.assertEqual([r for r in self.D.k.rows("daemon") if r["type"] == "refused"], [])
        self.D.relay.drop(self.D.mailboxes[self.D.S["devices"][-1]["id"]].id, b'{"v":1,"epk":"a","n":"b","ct":"c"}')
        self.send(dx, {"type": "decision.approve", "approval": {"cred": 5}})   # malformed, from the phone (M1)
        self.send(dx, {"type": "latch.pause"})                                  # the inbox still reads after it
        for _ in range(30):
            if self.D.k.latch()["paused"]:
                break
            time.sleep(0.2)
        self.assertTrue(self.D.k.latch()["paused"])
        self.assertGreaterEqual(self.D.junk[self.D.S["devices"][-1]["id"]], 2)

    def test_4_9_12_14_through_the_relay(self):
        mb, psk, dx, out = self.pair()
        self.assertIn("pending", out)
        # 4: the relay's stored bytes are sealed
        raw = self.D.relay.raw_bytes(mb.id)
        self.assertNotIn(MARKER.encode(), raw)
        self.assertIn(b'"ct"', raw)
        sync, _ = self.inbox(mb, psk, lambda m: m["type"] == "sync" and m["items"])
        self.assertFalse(sync["approver"])
        it = next(i for i in sync["items"] if i["kind"] == "proposal" and i["id"] == "p1")
        # 9: what the phone shows hashes to what it signs
        self.assertIn(MARKER, it["text"])
        self.assertEqual(A.decision_hash(it["decision"]).hex(), it["decision_hash"])
        self.assertEqual("sha256:" + C.sha256(it["text"].encode()).hex(), it["decision"]["after_sha256"])
        a = soft("get", self.store, challenge=C.b64u(bytes.fromhex(it["decision_hash"])))
        # 14: a phone that is paired, not yet an approver, is refused and told why
        with self.assertRaises(Refused) as e:
            self.D.approve(it["decision_hash"], a, "phone", self.D.S["devices"][-1]["id"])
        self.assertIn("owner key", e.exception.msg)
        self.owner_adds_pending()
        sync, _ = self.inbox(mb, psk, lambda m: m["type"] == "sync" and m.get("approver"))
        it = next(i for i in sync["items"] if i["kind"] == "proposal" and i["id"] == "p1")
        # 12: overtaken while it sat in the relay: refused, recorded, and the phone is told so
        a = soft("get", self.store, challenge=C.b64u(bytes.fromhex(it["decision_hash"])))
        self.rig.propose("p2", b"Add: another.\n")
        self.send(dx, {"type": "decision.approve", "hash": it["decision_hash"], "approval": a})
        res, _ = self.inbox(mb, psk, lambda m: m["type"] == "decision.result")
        self.assertFalse(res["ok"])
        self.assertEqual(res["code"], "overtaken")
        self.assertIn("Something else happened first", res["why"])
        # and approved afresh, it holds
        self.D.broadcast_state()
        sync, _ = self.inbox(mb, psk, lambda m: m["type"] == "sync" and any(
            i.get("id") == "p1" and i["decision_hash"] != it["decision_hash"] for i in m["items"]))
        it2 = next(i for i in sync["items"] if i.get("id") == "p1")
        a = soft("get", self.store, challenge=C.b64u(bytes.fromhex(it2["decision_hash"])))
        self.send(dx, {"type": "decision.approve", "hash": it2["decision_hash"], "approval": a})
        res, _ = self.inbox(mb, psk, lambda m: m["type"] == "decision.result")
        self.assertTrue(res["ok"], res)
        # unpairing stops the phone at once, and writes the owner's decision to remove its key
        out = self.D.unpair(self.D.S["devices"][-1]["id"])
        self.assertTrue(os.path.exists(out["decision_file"]))
        why = [r["data"]["why"] for r in self.D.k.rows("daemon") if r["type"] == "refused"]
        self.assertEqual(why, ["not-an-approver", "overtaken"])

    def test_6_an_unpaired_phones_approval_is_refused_and_recorded(self):
        mb, psk, dx, out = self.pair()
        self.owner_adds_pending()
        dev = self.D.S["devices"][-1]["id"]
        sync, _ = self.inbox(mb, psk, lambda m: m["type"] == "sync" and m.get("approver"))
        it = next(i for i in sync["items"] if i.get("id") == "p1")
        a = soft("get", self.store, challenge=C.b64u(bytes.fromhex(it["decision_hash"])))
        self.D.unpair(dev)
        self.inbox(mb, psk, lambda m: m["type"] == "pair.unpaired")
        self.send(dx, {"type": "decision.approve", "hash": it["decision_hash"], "approval": a})
        res, _ = self.inbox(mb, psk, lambda m: m["type"] == "decision.result")
        self.assertEqual((res["ok"], res["code"]), (False, "unpaired"))
        refused = [r["data"] for r in self.D.k.rows("daemon") if r["type"] == "refused"]
        self.assertEqual(refused[-1]["why"], "unpaired")
        self.assertEqual(refused[-1]["decision"], "sha256:" + it["decision_hash"])
        self.assertEqual([p["status"] for p in self.D.proposals() if p["id"] == "p1"], ["waiting"])

    def test_m7_a_long_proposal_still_lets_the_sync_through(self):
        self.rig.propose("big", ("x" * 51000 + "\n").encode())
        mb, psk, dx, out = self.pair()
        sync, _ = self.inbox(mb, psk, lambda m: m["type"] == "sync")
        big = next(i for i in sync["items"] if i.get("id") == "big")
        self.assertTrue(big["too_long"])
        self.assertIsNone(big["text"])
        self.assertTrue(any(i.get("id") == "p1" and i["text"] for i in sync["items"]))


if __name__ == "__main__":
    unittest.main()
