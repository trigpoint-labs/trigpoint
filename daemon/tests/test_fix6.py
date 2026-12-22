# SPDX-License-Identifier: Apache-2.0
"""Round 6 findings, each with the test that shows it fixed."""
import json
import os
import time
import unittest

from kit import passkey
from test_fix5 import Base, cli, raw_append

from trigpoint_daemon import keeper as K
from trigpoint_daemon import limits as L
from trigpoint_daemon.core import Refused
from trigpoint_daemon.relay_local import Mailbox, Relay
from trigpoint_disc import jcs


class Round6(Base):
    def break_it(self):
        p = os.path.join(self.rig.place, "lock", "caps.json")
        with open(p, "rb") as f:
            was = f.read()
        os.remove(p)
        return p, was

    def test_m1_an_unsound_place_shows_on_today_and_status(self):
        self.break_it()
        t = self.D.today()
        self.assertTrue(t["unsound"])
        self.assertTrue(self.D.status_line()["unsound"])

    def test_m1_a_pause_the_place_wont_take_says_it_holds_here(self):
        self.break_it()
        out = self.D.pause("the owner", "local page", "stop")
        self.assertTrue(out.get("local"))
        self.assertTrue(out.get("why"))
        with self.assertRaises(L.Paused):
            self.g.check("m", 100)

    def test_m4_a_place_put_back_as_it_was_is_taken_again(self):
        p, was = self.break_it()
        self.k.guard()
        self.assertTrue(self.k.unsound)
        with open(p, "wb") as f:
            f.write(was)
        self.k.guard()
        self.assertIsNone(self.k.unsound)
        self.g.check("m", 100)                         # calls go on

    def test_l1_a_write_that_fails_keeps_its_marker(self):
        self.assertTrue(self.k.marker)
        with self.assertRaises(RuntimeError):
            with self.k.writing():
                raise RuntimeError("stopped mid-write")
        self.assertTrue(os.path.exists(self.k.marker))
        with self.k.writing():
            pass
        self.assertFalse(os.path.exists(self.k.marker))

    def test_m2_a_lift_never_waives_a_limit_signed_after_its_pause(self):
        self.k.pause("the daemon", "daemon", "paused: day spend", limit="day_cents", period="2027-01-01")
        st = self.k.latch()
        self.k.append("lift", {"lift": {"pause_row": st["pause_row"]}, "approval": None})
        self.k._lift_holds = lambda dg, r: True
        self.assertIn(("day_cents", "2027-01-01"), self.k.waived())
        rows = self.k.rows
        later = {"type": "change", "time": "9999-01-01T00:00:00Z", "data": {"target": "caps"}}
        self.k.rows = lambda log: rows(log) + ([later] if log == "lock" else [])
        self.assertNotIn(("day_cents", "2027-01-01"), self.k.waived())

    def test_l2_check_lifts_skips_a_line_that_isnt_a_row(self):
        with open(os.path.join(self.rig.place, "logs", "daemon.jsonl"), "ab") as f:
            f.write(b"[1, 2]\n\"x\"\n")
        K.check_lifts(self.rig.place)

    def test_l8_a_key_file_with_leading_whitespace_is_still_named(self):
        p = os.path.join(self.rig.dir, "ws.key")
        with open(self.rig.owner_key, "rb") as f:
            body = f.read()
        with open(p, "wb") as f:
            f.write(b"\n  \t" + body)
        self.assertTrue(K.is_key_file(p))
        self.assertEqual(K._head(p, 1), K._head(self.rig.owner_key, 1))

    def test_l11_the_daemon_acks_only_what_it_has_handled(self):
        r = Relay()
        mb = Mailbox(r)
        for i in range(3):
            r.drop(mb.id, json.dumps({"v": 1, "epk": "A", "n": "B", "ct": str(i)}).encode())
        code, items = mb.collect(ack=False)
        self.assertEqual(len(items), 3)
        self.assertEqual(len(mb.collect(ack=False)[1]), 3)           # nothing acked: all still there
        mb.ack_through(items[0]["seq"])
        mb.after = items[0]["seq"]
        self.assertEqual(len(mb.collect(ack=False)[1]), 2)

    def test_l4_a_cut_reply_names_the_reply_limit(self):
        import inspect
        self.assertIn("reply limit; it counts as", inspect.getsource(L))


class Reader6(Base):
    def test_m3_check_decision_shows_before_and_after_and_holds_the_owners(self):
        pk = passkey(os.path.join(self.rig.dir, "p.json"))
        out = self.D._pend("Laptop", "local page", pk)
        rc, so, se = cli("check-decision", out["decision_file"])
        self.assertEqual(rc, 0, se)
        self.assertIn("owners and the log key: unchanged", so)
        with open(out["decision_file"]) as f:
            df = json.load(f)
        df["statement_before"]["owners"] = []                 # a "before" that isn't the roles signed
        bad = os.path.join(self.rig.dir, "bad.json")
        with open(bad, "w") as f:
            json.dump(df, f)
        self.assertEqual(cli("check-decision", bad)[0], 1)


if __name__ == "__main__":
    unittest.main()
