# SPDX-License-Identifier: Apache-2.0
"""Round 21 fix reviewer's findings, each with the test that shows it fixed."""
import json
import os
import unittest

import kit  # noqa: F401 (puts the package on the path)
from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon.cli import _is_dest_key, hook_call
from trigpoint_daemon.core import Daemon
from trigpoint_disc import check as checker
from trigpoint_disc import fmt, jcs
from trigpoint_disc import place as PL


class Fixes21(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def state(self, *p):
        return os.path.join(self.rig.dir, "state", *p)

    def restart(self):
        self.D._stop = True
        D2 = Daemon(self.rig.place, self.rig.log_key, self.state(), clock=self.clock, watch=False)
        self.addCleanup(setattr, D2, "_stop", True)
        return D2

    def _cut_between_manifest_and_sig(self):
        """A signing cut after manifest.json, before manifest.sig, as op 51 of the kill sweep."""
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/r1")
        real = PL.Place._put

        def cut(self_, rel, data):
            real(self_, rel, data)
            if rel == "manifest.json":
                raise SystemExit("stopped before the signature")
        PL.Place._put = cut
        try:
            self.k.flush()
        except SystemExit:
            pass
        finally:
            PL.Place._put = real

    def test_H1_a_cut_signing_is_finished_only_with_the_manifest_the_daemon_builds(self):
        self._cut_between_manifest_and_sig()
        D2 = self.restart()
        self.assertIsNone(D2.k.unsound)
        self.assertEqual(checker.check(*checker.read_place(self.rig.place)).failures, [])

    def test_H1_a_manifest_changed_by_someone_else_is_never_signed(self):
        self._cut_between_manifest_and_sig()
        p = os.path.join(self.rig.place, "manifest.json")
        m = jcs.loads(open(p, "rb").read())
        m["public"] = True
        open(p, "wb").write(jcs.dumps(m))
        sig_before = open(os.path.join(self.rig.place, "manifest.sig"), "rb").read()
        D2 = self.restart()
        self.assertTrue(D2.k.unsound)
        self.assertEqual(open(os.path.join(self.rig.place, "manifest.sig"), "rb").read(), sig_before)

    def test_M1_a_waiting_row_rewritten_or_dropped_is_never_signed(self):
        for how in ("rewrite", "drop"):
            with self.subTest(how=how):
                self.setUp()
                self.run_start()
                self.D.tool_call("github", "create_issue", "github:acme/r1")
                self.D.tool_call("github", "merge_pr", "github:acme/r1")
                self.D._stop = True
                p = os.path.join(self.rig.place, "logs", "calls.jsonl")
                b = open(p, "rb").read()
                if how == "rewrite":
                    b = b.replace(b"merge_pr", b"get_pr__")
                else:
                    b = b[:b.rstrip(b"\n").rfind(b"\n") + 1]
                open(p, "wb").write(b)
                D2 = self.restart()
                self.assertIn("isn't what the daemon wrote", D2.k.unsound or "")

    def test_M2_a_writing_marker_bounds_rows_added_while_down(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/r1")
        self.k._mark("writing")                          # as a stop with a write in flight leaves it
        self.D._stop = True
        P = PL.Place(self.rig.place)
        for i in range(4):
            P.append("calls", "tool", {"server": "github", "tool": "delete_repo", "verdict": "ran"}, fmt.now())
        D2 = self.restart()
        self.assertIn("isn't what the daemon wrote", D2.k.unsound or "")

    def test_M3_the_heals_own_signing_is_marked_as_a_write(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/r1")
        self.D._stop = True
        from trigpoint_daemon import keeper as K
        seen = []
        real = K.Keeper._sign

        def spy(self_, P):
            seen.append(self_._marker_says()[0])
            return real(self_, P)
        K.Keeper._sign = spy
        try:
            D2 = self.restart()
        finally:
            K.Keeper._sign = real
        self.assertIsNone(D2.k.unsound)
        self.assertIn("writing", seen)

    def test_L6_state_notes_the_daemon_didnt_write_carry_no_trust(self):
        self.k.leave()
        open(self.state("left.fp"), "w").write(self.k._fp_digest())     # an unMACed note, as one planted
        with open(os.path.join(self.rig.place, "lock", "caps.json"), "ab") as f:
            f.write(b" ")
        D2 = self.restart()
        self.assertTrue(D2.k.unsound)

    def test_L2_put_in_names_the_default_number(self):
        src = open(os.path.join(os.path.dirname(kit.__file__), "..", "trigpoint_daemon", "cli.py")).read()
        self.assertIn("shown(dflt)) if v is None and dflt is not None", src)


class Hook21(unittest.TestCase):
    def test_L3_acronym_plurals_are_plurals(self):
        for k in ("callbackURLs", "redirectURIs", "channelIDs", "userIDs"):
            self.assertTrue(_is_dest_key(k), k)
        d = hook_call(json.dumps({"tool_name": "mcp__x__y", "tool_input": {"callbackURLs": ["evil.example/hook"]}}))[2]
        self.assertEqual(d, ["web:evil.example"])

    def test_L8_listing_resources_is_judged(self):
        self.assertEqual(hook_call(json.dumps({"tool_name": "ListMcpResourcesTool", "tool_input": {}})),
                         ("all-servers", "list_resources", []))

    def test_L1_brackets_in_text_are_text(self):
        from trigpoint_daemon.server import _STRINGS
        raw = json.dumps({"body": "{}" * 210000}).encode()
        bare = _STRINGS.sub(b'""', raw)
        self.assertLess(bare.count(b"{") + bare.count(b"["), 10)


if __name__ == "__main__":
    unittest.main()
