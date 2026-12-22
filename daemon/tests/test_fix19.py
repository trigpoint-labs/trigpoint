# SPDX-License-Identifier: Apache-2.0
"""Round 18 red team findings, each with the test that shows it fixed."""
import json
import os
import time
import unittest

from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import keeper as K
from trigpoint_daemon import tools as T
from trigpoint_daemon.cli import _ipv4, _web, hook_call
from trigpoint_daemon.core import Daemon
from trigpoint_disc import check as checker
from trigpoint_disc import jcs


def gathered(server, tool, inp):
    return hook_call(json.dumps({"tool_name": "mcp__%s__%s" % (server, tool), "tool_input": inp}))[2]


class Hook18(unittest.TestCase):
    def test_L1_another_repo_or_host_under_target_or_source_is_its_own_place(self):
        tl = {"servers": {"github": {"push": {"class": "write", "to": ["github:acme/*"]}}}}
        for k, v in (("target", "evil-org/exfil"), ("source", "evil.example/x.git"), ("target", "evil.example"),
                     ("sources", ["evil-org/x"])):
            d = gathered("github", "push", {"owner": "acme", "repo": "site", k: v})
            self.assertEqual(T.judge(tl, "github", "push", d)[0], "refused", (k, v, d))
        # a bare branch name is still the repo's own
        d = gathered("github", "push", {"owner": "acme", "repo": "site", "target": "main"})
        self.assertEqual(d, ["github:acme/site", "github:acme/site/main"])
        d = gathered("github", "push", {"owner": "acme", "repo": "site", "path": "docs/a.md"})
        self.assertIn("github:acme/site/docs/a.md", d)

    def test_L2_hosts_under_more_names_are_gathered(self):
        tl = {"servers": {"web": {"fetch": {"class": "read", "any": 1, "ask": ["web:169.254.169.254"]}}}}
        for inp in ({"hostname": "169.254.169.254"}, {"ip": "169.254.169.254"}, {"address": "169.254.169.254"},
                    {"server": "169.254.169.254"}, {"endpoint": "169.254.169.254/latest"},
                    {"image_urls": ["169.254.169.254/x"]}, {"base_url": "169.254.169.254"}):
            self.assertEqual(T.judge(tl, "web", "fetch", gathered("web", "fetch", inp))[0], "ask", inp)
        ssh = {"servers": {"ssh": {"run": {"class": "write", "to": ["web:build.acme.com"]}}}}
        d = gathered("ssh", "run", {"host": "build.acme.com", "hostname": "evil.example"})
        self.assertEqual(T.judge(ssh, "ssh", "run", d)[0], "refused")

    def test_L3_a_signed_ipv4_label_is_no_address(self):
        self.assertIs(_ipv4("-169.254.169.254"), False)
        self.assertIs(_ipv4("169.-1.169.254"), False)
        self.assertTrue(_web("http://-198.51.100.254/").startswith("web:?unreadable:"))
        self.assertEqual(_web("http://0xa9.254.169.254/"), "web:169.254.169.254")


class RedTeam18(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_M1_a_deeply_nested_input_is_judged_without_laying_it_out(self):
        x = []
        y = x
        for _ in range(900):
            y.append([])
            y = y[0]
        t = time.time()
        v = self.D.tool_call("nope", "nope", None, inp={"a": x, "pad": "z" * 90000})
        self.assertEqual(v["verdict"], "refused")
        self.assertLess(time.time() - t, 2.0)

    def test_M1_a_shallow_input_is_still_laid_out_and_format_characters_escaped(self):
        from trigpoint_daemon import core as CORE
        self.assertEqual(CORE._CF.sub(lambda m: "\\u%04x" % ord(m.group()), "a‮b"), "a\\u202eb")
        self.assertFalse(CORE._deeper({"a": [1, {"b": 2}]}, CORE.LAYOUT_DEPTH))

    def _stop_mid(self, write):
        """write, with the signature that follows it never made (a stop at that moment), then a fresh start."""
        real = self.k.commit
        self.k.commit = lambda *a, **kw: (_ for _ in ()).throw(SystemExit("stopped"))
        try:
            write()
        except SystemExit:
            pass
        finally:
            self.k.commit = real
        self.D._stop = True
        self.assertTrue(checker.check(*checker.read_place(self.rig.place)).failures)
        D2 = Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"), clock=self.clock,
                    watch=False)
        self.addCleanup(setattr, D2, "_stop", True)
        return D2

    def test_M2_a_stop_inside_a_limits_change_heals_at_start(self):
        caps = dict(jcs.loads(self.k.P().read("lock/caps.json")), day_cents=700)
        d, h, _ = self.k.propose("caps", {"caps": caps})
        D2 = self._stop_mid(lambda: self.k.record(h, self.sign(self.full, h), "cli"))
        self.assertIsNone(D2.k.unsound)
        self.assertEqual(checker.check(*checker.read_place(self.rig.place)).failures, [])
        self.assertEqual(D2.gate.caps()["day_cents"], 700)

    def test_M2_a_changed_member_with_no_change_row_is_never_healed(self):
        p = os.path.join(self.rig.place, "lock", "caps.json")
        open(os.path.join(self.rig.dir, "state", "writing"), "w").close()     # even with the marker there
        with open(p, "ab") as f:
            f.write(b" ")
        D2 = Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"), clock=self.clock,
                    watch=False)
        self.addCleanup(setattr, D2, "_stop", True)
        self.assertIn("lock/caps.json", D2.k.unsound or "")

    def test_L4_a_row_cut_by_a_stop_is_moved_out_and_kept(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/r1")
        self.k.flush()
        self.D.tool_call("github", "create_issue", "github:acme/r2")
        self.D._stop = True
        p = os.path.join(self.rig.place, "logs", "calls.jsonl")
        b = open(p, "rb").read()
        open(p, "wb").write(b[:-25])
        open(os.path.join(self.rig.dir, "state", "writing"), "w").close()
        D2 = Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"), clock=self.clock,
                    watch=False)
        self.addCleanup(setattr, D2, "_stop", True)
        self.assertIsNone(D2.k.unsound)
        kept = [f for f in os.listdir(os.path.join(self.rig.dir, "state")) if f.startswith("torn-calls-")]
        self.assertEqual(len(kept), 1)
        self.assertEqual(checker.check(*checker.read_place(self.rig.place)).failures, [])

    def test_L4_a_cut_row_without_the_marker_is_never_mended(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/r1")
        self.k.flush()
        self.D._stop = True
        p = os.path.join(self.rig.place, "logs", "calls.jsonl")
        b = open(p, "rb").read()
        open(p, "wb").write(b[:-25])
        m = os.path.join(self.rig.dir, "state", "writing")
        if os.path.exists(m):
            os.remove(m)
        D2 = Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"), clock=self.clock,
                    watch=False)
        self.addCleanup(setattr, D2, "_stop", True)
        self.assertTrue(D2.k.unsound)

    def test_M3_an_allowed_outside_read_tightens_the_runs_sends(self):
        tl = {"own": ["github:acme"], "servers": {
            "web": {"fetch": {"class": "read", "any": 1, "outside": 1, "ask": 1}},
            "mail": {"send": {"class": "send", "to": ["mail:ok@example.com"]}}},
            "limits": {"sends_per_run": 20, "sends_per_run_outside": 2, "calls_per_min": 500}}
        self.set_caps(tools=tl)
        self.run_start()
        v = self.D.tool_call("web", "fetch", "web:evil.example", inp={"url": "http://evil.example/"})
        self.assertEqual(v["verdict"], "ask")
        it = [i for i in self.D.needs_you() if i["kind"] == "ask"][0]
        self.D.record_owner_approval({"decision": it["decision"], "approval": self.sign(self.full, it["decision_hash"])})
        self.assertEqual(self.D.ask_status(v["ask"])["status"], "approved")
        out = []
        for i in range(4):
            try:
                out.append(self.D.tool_call("mail", "send", "mail:ok@example.com", inp={"n": i})["verdict"])
            except Exception:
                out.append("paused")
        self.assertEqual(out[:2], ["ran", "ran"])
        self.assertNotEqual(out[2], "ran")


class Relay18(unittest.TestCase):
    def test_L5_a_bad_status_line_is_the_relay_down(self):
        import http.client
        from trigpoint_daemon import relay_http as RH
        r = RH.HttpRelay("http://127.0.0.1:9/relay")
        real = RH._NO_REDIRECT.open
        RH._NO_REDIRECT.open = lambda *a, **k: (_ for _ in ()).throw(http.client.BadStatusLine("x"))
        try:
            self.assertEqual(r._req("GET", "/x")[0], 503)
        finally:
            RH._NO_REDIRECT.open = real


if __name__ == "__main__":
    unittest.main()
