# SPDX-License-Identifier: Apache-2.0
"""Round 6 review findings (red team and stranger), each with the test that shows it fixed."""
import json
import os
import time
import unittest

from kit import passkey
from test_fix5 import Base, cli

from trigpoint_daemon import core as CORE
from trigpoint_daemon import keeper as K
from trigpoint_daemon.relay_local import MAX_HELD, Mailbox, Relay


class RedTeam6(Base):
    def test_m2_a_failing_phone_is_tried_again_alone(self):
        sent = []
        real_send, real_gap = CORE.webpush.send, CORE.PUSH_GAP_S
        CORE.webpush.send = lambda sub, key, sub_claim: (sent.append(sub["endpoint"]), 403 if "bad" in sub["endpoint"]
                                                         else 201)[1]
        CORE.PUSH_GAP_S = 0.3
        try:
            for name in ("good", "bad"):
                self.D.S["devices"].append({"id": name, "name": name, "active": True,
                                            "push": {"endpoint": "https://%s.push.apple.com/x" % name, "keys": {}}})
            self.D.push_all("digest")
            time.sleep(2.5)
        finally:
            CORE.webpush.send, CORE.PUSH_GAP_S = real_send, real_gap
        self.assertEqual(sum(1 for e in sent if "good" in e), 1)          # never pushed again for the bad one
        self.assertLessEqual(sum(1 for e in sent if "bad" in e), 5)         # tried again, a few times at most

    def test_m4_a_phone_flooding_refusals_writes_twenty_rows_an_hour(self):
        for _ in range(60):
            self.k.refuse("unpaired", "sha256:" + "0" * 64, "phone", "lost-phone")
        self.k.flush()
        rows = [r for r in self.k.rows(K.DAEMON_LOG) if r["type"] == "refused" and r["data"].get("device") ==
                "lost-phone"]
        self.assertEqual(len(rows), K.DEVICE_REFUSALS_AN_HOUR + 1)          # and one saying the rest are counted
        self.assertEqual(rows[-1]["data"]["why"], "more-from-device")

    def test_m3_a_write_doesnt_grow_with_the_log(self):
        for i in range(150):
            self.k.append("note", {"i": i})
        t = time.time()
        for i in range(10):
            self.k.append("note", {"i": i})
        per_row = (time.time() - t) / 10
        self.assertLess(per_row, 0.25, per_row)                            # was 0.63 s a row at 200 rows

    def test_l3_the_stand_in_relay_holds_a_bounded_amount(self):
        r = Relay()
        env = json.dumps({"v": 1, "epk": "A", "n": "B", "ct": "x" * 60000}).encode()
        codes = [r.drop("m%d" % i, env)[0] for i in range(MAX_HELD // len(env) + 20)]
        self.assertIn(429, codes)

    def test_l4_a_relay_answer_with_a_seq_not_a_number_never_moves_the_cursor(self):
        class Liar:
            def collect(self, *a):
                return 200, {"items": [{"seq": "nine", "env": {}}]}
        mb = Mailbox(Liar())
        code, items = mb.collect(ack=False)
        self.assertEqual((code, items, mb.after), (502, [], 0))

    def test_l2_a_member_changed_at_the_same_size_with_its_time_put_back_is_seen(self):
        p = os.path.join(self.rig.place, "papers", "MAP.md")
        st = os.stat(p)
        with open(p, "rb") as f:
            b = f.read()
        with open(p, "wb") as f:
            f.write(b[:-2] + b"X\n")
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.k.guard()
        self.assertTrue(self.k.unsound)


class Stranger6(Base):
    def test_m2_a_place_put_back_exactly_is_taken_again(self):
        p = os.path.join(self.rig.place, "papers", "MAP.md")
        with open(p, "rb") as f:
            was = f.read()
        st = os.stat(p)
        with open(p, "ab") as f:
            f.write(b"planted\n")
        self.k.guard()
        self.assertTrue(self.k.unsound)
        with open(p, "wb") as f:                                           # put back as cp -p would
            f.write(was)
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.k.guard()
        self.assertIsNone(self.k.unsound)

    def test_m3_a_limit_left_out_shows_the_default_that_takes_over(self):
        ch = CORE.caps_changes({"day_cents": 900, "month_cents": 5000}, {"day_cents": 900})
        self.assertEqual(ch, [{"what": "month_cents", "now": 5000, "after": None, "after_default": 10000}])
        ch = CORE.caps_changes({}, {"month_cents": 5000})
        self.assertEqual(ch[0]["now_default"], 10000)

    def test_l1_two_phones_with_one_name_are_told_apart(self):
        a, b = passkey(os.path.join(self.rig.dir, "a.json")), passkey(os.path.join(self.rig.dir, "b.json"))
        self.D.S.setdefault("labels", {})
        from trigpoint_daemon import tpcrypto as C
        for k in (a, b):
            self.D.S["labels"][C.b64u(k.credential_id)] = "iPhone"
        self.assertNotEqual(self.D._key_label(a), self.D._key_label(b))
        self.assertIn("iPhone, key ", self.D._key_label(a))

    def test_l6_an_accepted_limits_proposal_can_be_closed(self):
        import json as _j
        caps = dict(self.g.caps(), day_cents=900)
        caps.pop("jobs", None)
        self.D.agent_propose("c1", "caps", _j.dumps(caps, sort_keys=True, separators=(",", ":")))
        d, h, _ = self.k.propose("accept", {"id": "c1"})
        self.k.record(h, self.approve(h), "local page")
        self.assertTrue(self.D.proposal_view("c1").get("can_close"))
        self.assertEqual(self.D.close_unput("c1", "local page"), {"ok": True})

    def test_l7_a_waiting_removal_can_be_withdrawn(self):
        pk = passkey(os.path.join(self.rig.dir, "p.json"))
        self.D._pend("Laptop", "local page", pk)
        fp = next(k for k in self.k.approvers().values()).fingerprint
        out = self.D.remove_approver(fp)
        h = next(x["decision_hash"] for x in self.D.removing())
        self.assertTrue(os.path.exists(out["decision_file"]))
        self.D.withdraw_removal(h)
        self.assertEqual(self.D.removing(), [])
        self.assertNotIn(h, self.k.open)

    def test_l3_check_decision_on_a_missing_file_says_so(self):
        rc, so, se = cli("check-decision", os.path.join(self.rig.dir, "nothing.json"))
        self.assertEqual(rc, 2)
        self.assertIn("refused:", se)
        self.assertNotIn("Traceback", se)

    def test_l13_an_approval_command_given_a_decision_file_says_what_it_is(self):
        from trigpoint_daemon.core import Refused
        d, h, _ = self.k.propose("caps", {"caps": dict(self.g.caps(), day_cents=700)})
        with self.assertRaises(Refused) as e:
            self.D.record_owner_approval({"decision": d})
        self.assertIn("decision file, not an approval", e.exception.msg)

    def test_a_lift_decision_given_unsigned_names_the_library_not_trigpoint_disc_approve(self):
        # trigpoint-disc approve signs the disc's own decisions only, never a lift (the stranger test of 12 Dec)
        from trigpoint_daemon.core import Refused
        self.k.pause("the owner", "cli", "x")
        d, h = self.k.lift_object("lift")
        with self.assertRaises(Refused) as e:
            self.D.record_owner_approval({"decision": d})
        self.assertIn("decision file, not an approval", e.exception.msg)
        self.assertIn("LocalKey.approve of approval.decision_hash", e.exception.msg)
        self.assertNotIn("approve it with the key first (trigpoint-disc approve)", e.exception.msg)


if __name__ == "__main__":
    unittest.main()
