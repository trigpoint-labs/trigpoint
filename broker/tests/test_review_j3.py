# SPDX-License-Identifier: Apache-2.0
"""Joint review J3: only the tools GitHub's server serves by default are served (the method change); optional fields
given only in part are judged where the server acts, or as a place that can't be named (1); a large call waits for
the daemon and is recorded when it can't be judged (3); the redactor's start of a token is past its public prefix (5);
status says checking from the start of a re-check (10); a slow re-check is never taken for a pin that doesn't match
(11)."""
import importlib.util
import json
import os
import threading
import time
import unittest

import bkit
from test_core import Served
from trigpoint_broker import fsutil
from trigpoint_broker.maps import UNNAMED, DestRefused, ToolMap, map_problem
from trigpoint_broker.backstop import Backstop as Redactor, first_part, forms as variants


def maker():
    spec = importlib.util.spec_from_file_location("make_github_map", os.path.join(bkit.ROOT, "tools",
                                                                                  "make_github_map.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class MethodChange(unittest.TestCase):
    def setUp(self):
        self.m = ToolMap.load(bkit.MAP)

    def test_only_the_default_tools_are_served(self):
        served = {n for n, e in self.m.tools.items() if not e.get("hide")}
        self.assertEqual(served, set(maker().SERVED))
        self.assertEqual(len(served), 46)
        with open(os.path.join(bkit.ROOT, "pins", "github-mcp-server.json")) as f:
            self.assertEqual(len(served), json.load(f)["tools_default"])
        # every other tool keeps its audited entry, hidden
        for n, e in self.m.tools.items():
            self.assertIn("class", e, n)
            self.assertIn("dest", e, n)
        self.assertTrue(self.m.hidden("delete_repository"))
        self.assertTrue(self.m.hidden("a_tool_the_map_doesnt_name"))   # unmapped: hidden, never a write
        self.assertFalse(self.m.hidden("issue_read"))

    def test_a_hidden_entry_is_checked_like_any(self):
        bad = {"server": "github", "tools": {"a": {"hide": 1, "class": "rule", "dest": []}}}
        self.assertTrue(map_problem(bad))
        bad = {"server": "github", "tools": {"a": {"hide": 1, "class": "read", "dest": ["github:{x"]}}}
        self.assertTrue(map_problem(bad))
        self.assertIsNone(map_problem({"server": "github", "tools": {"a": {"hide": 1}}}))
        self.assertTrue(map_problem({"server": "github", "unmapped": "show", "tools": {}}))


class PartialFields(unittest.TestCase):
    def setUp(self):
        self.m = ToolMap.load(bkit.MAP)

    def test_optional_fields_given_in_part_are_unnamed_unless_the_map_says(self):
        m = ToolMap({"server": "github", "tools": {
            "t": {"class": "write", "dest": ["github:{a?}/{b?}"]},
            "h": {"class": "write", "dest": ["github:{a?}/{b}"]}}})
        self.assertEqual(m.dests("t", {"a": "x"}), [UNNAMED])
        self.assertEqual(m.dests("t", {"b": "y"}), [UNNAMED])
        self.assertEqual(m.dests("t", {"a": "x", "b": "y"}), ["github:x/y"])
        self.assertEqual(m.dests("t", {}), [])
        self.assertEqual(m.dests("h", {"b": "y"}), [UNNAMED])                  # never github:/y
        self.assertIn("gives a without b", m.why_unnamed("t", {"a": "x"}))
        self.assertIsNone(m.why_unnamed("t", {"a": "x", "b": "y"}))

    def test_issue_dependency_write_is_judged_where_the_server_fills_it(self):
        d = self.m.dests
        base = {"method": "add", "type": "blocked_by", "owner": "acme", "repo": "site", "issue_number": 1,
                "related_issue_number": 2}
        self.assertEqual(d("issue_dependency_write", dict(base, related_owner="victim")),
                         ["github:acme/site", "github:victim/site"])
        self.assertEqual(d("issue_dependency_write", dict(base, related_repo="infra")),
                         ["github:acme/infra", "github:acme/site"])
        self.assertEqual(d("issue_dependency_write", dict(base, related_owner="", related_repo="x")),
                         ["github:acme/site", "github:acme/x"])
        self.assertEqual(d("issue_dependency_write", base), ["github:acme/site"])

    def test_the_audit_of_every_optional_template(self):
        d = self.m.dests
        for t in ("list_notifications", "mark_all_notifications_read"):
            self.assertEqual(d(t, {"owner": "acme"}), [])              # the login's own notifications: no place
            self.assertEqual(d(t, {"repo": "site"}), [])
            self.assertEqual(d(t, {"owner": "acme", "repo": "site"}), ["github:acme/site"])
        for t, extra in (("issue_write", {"method": "create", "title": "t"}), ("create_issue", {"title": "t"}),
                         ("projects_write", {"method": "add_project_item"})):
            for half in ({"parent_owner": "v"}, {"parent_repo": "r"}) if t != "projects_write" else \
                    ({"item_owner": "v"}, {"item_repo": "r"}):
                with self.assertRaises(DestRefused) as e:
                    d(t, dict({"owner": "acme", "repo": "site"}, **extra, **half))
                self.assertIn("go together", str(e.exception))
        self.assertEqual(d("ui_get", {"method": "issue_types", "owner": "acme", "repo": "site"}), ["github:acme"])
        self.assertEqual(d("ui_get", {"method": "labels", "owner": "acme", "repo": "site"}), ["github:acme/site"])
        self.assertEqual(d("list_discussions", {"owner": "acme"}), ["github:acme/.github"])
        self.assertEqual(d("list_discussion_categories", {"owner": "acme", "repo": "x"}), ["github:acme/x"])
        self.assertEqual(d("list_issue_types", {"owner": "acme"}), ["github:acme"])
        self.assertEqual(d("repository_ruleset_read", {"level": "organization", "method": "list", "owner": "x",
                                                       "org": "acme"}), ["github:acme"])
        self.assertEqual(d("projects_write", {"method": "update_project_items", "owner": "acme"}),
                         ["github:acme", UNNAMED])
        self.assertEqual(d("get_teams", {}), [])
        # what the owner is told of them
        notes = dict(self.m.notes())
        self.assertIn("issue_types", notes.get("ui_get", ""))
        self.assertIn("go together", notes.get("issue_write", ""))
        # hidden tools aren't shown to the owner; their entries say the same when unhidden
        unhidden = ToolMap(dict(self.m.data, tools={n: {k: v for k, v in e.items() if k != "hide"}
                                                     for n, e in self.m.tools.items()}))
        notes = dict(unhidden.notes())
        self.assertIn("acts at its owner", notes["issue_dependency_write"])
        self.assertIn("as if it gave none", notes["list_notifications"])
        self.assertIn(".github", notes["list_discussions"])

    def test_every_optional_template_in_the_map_was_audited(self):
        """A template with two optional fields, or an optional field before another, says what the server does."""
        from trigpoint_broker.maps import _parse
        for name, e in self.m.tools.items():
            for t in e["dest"]:
                parts = _parse(t)[0]
                opt = [i for i, p in enumerate(parts) if p[3] is True]
                if len(opt) > 1 or any(i < len(parts) - 1 for i in opt):
                    self.assertIn(e.get("partial"), ("none", "refuse"), (name, t))


class Served46(Served):
    def setUp(self):
        self.stub = bkit.StubDaemon(lambda b: self.verdict(b))
        self.addCleanup(self.stub.close)
        self.bench = bkit.Bench(self.stub.port, self.stub.token, self.stub.pub.hex(), unhide=())
        self.addCleanup(self.bench.close)
        self.bench.pin()
        self.start()

    def test_a_hidden_tool_is_never_listed_and_refused_as_unknown(self):
        st, j, _ = self.agent.rpc("tools/list")
        names = {t["name"] for t in j["result"]["tools"] if t["name"].startswith("github__")}
        # all of them but the two whose every call pays (box test B2)
        self.assertEqual(names, {"github__" + n for n in maker().SERVED} -
                         {"github__assign_copilot_to_issue", "github__request_copilot_review"})
        for t in ("issue_dependency_write", "mark_all_notifications_read", "delete_repository", "x_new_tool"):
            j, _ = self.agent.call("github__" + t, {"owner": "acme"})
            self.assertEqual(j["error"]["message"], "Unknown tool: github__" + t)
            # a name the pin served (one the map hides) as it is; one it never served by its digest (J13 L6)
            want = t if t != "x_new_tool" else "unserved-" + __import__("hashlib").sha256(
                ("github__" + t).encode()).hexdigest()[:24]
            self.assertEqual(self.stub.bodies[-1], {"server": "github", "tool": want, "refuse": "unknown"})
        self.assertEqual(self.bench.fake_calls(), [])


class PartialThroughTheBroker(Served):
    def test_the_daemon_is_asked_about_where_the_server_acts(self):
        base = {"method": "add", "type": "blocked_by", "owner": "acme", "repo": "site", "issue_number": 1,
                "related_issue_number": 2}
        self.agent.call("github__issue_dependency_write", dict(base, related_owner="victim"))
        self.assertEqual(self.stub.bodies[-1]["to"], ["github:acme/site", "github:victim/site"])
        self.agent.call("github__mark_all_notifications_read", {"owner": "acme"})
        self.assertNotIn("to", self.stub.bodies[-1])                            # names no place
        self.assertEqual(self.stub.bodies[-1]["tool"], "mark_all_notifications_read")

    def test_a_partial_call_with_no_audit_is_unnamed_and_told_why(self):
        self.stop()
        m = json.load(open(self.bench.config["upstreams"]["github"]["map"]))
        m["tools"]["list_notifications"].pop("partial")
        with open(self.bench.config["upstreams"]["github"]["map"], "w") as f:
            json.dump(m, f)
        self.bench.pin()
        self.start()
        self.verdict = lambda b: {"verdict": "refused", "line": "refused: no."}
        j, _ = self.agent.call("github__list_notifications", {"owner": "acme"})
        self.assertEqual(self.stub.bodies[-1]["to"], [UNNAMED])
        self.assertIn("gives owner without repo", self.text(j))


class Busy(Served):
    """Item 3: a large call the daemon is too busy to take waits for a place, and is recorded when it gets none."""

    def test_it_waits_for_a_place(self):
        self.stub.busy = 3
        j, _ = self.agent.call("github__issue_write", {"owner": "acme", "repo": "site", "method": "create",
                                                       "title": "t", "body": "x" * 400000})
        self.assertFalse(j["result"].get("isError"), j)
        self.assertEqual(self.stub.busied, 3)
        self.assertEqual(len(self.bench.fake_calls()), 1)

    def test_one_that_gets_none_is_a_refused_row_with_a_small_body(self):
        self.broker.busy_wait = 1
        self.stub.busy = 10 ** 6
        j, _ = self.agent.call("github__issue_write", {"owner": "acme", "repo": "site", "method": "create",
                                                       "title": "t", "body": "x" * 400000})
        self.assertTrue(j["result"]["isError"])
        self.assertIn("busy with other large calls", self.text(j))
        b = dict(self.stub.bodies[-1])
        self.assertRegex(b.pop("same"), "^[0-9a-f]{64}$")   # its input's digest only, to tell it from another (J4 8)
        self.assertEqual(b, {"server": "github", "tool": "issue_write", "to": ["github:acme/site"], "refuse": "busy"})
        self.assertEqual(self.bench.fake_calls(), [])

    def test_a_request_too_large_or_deep_to_read_is_on_the_record(self):
        st, out, _ = self.agent.raw(b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":' +
                                    b"[" * 100000 + b"]" * 100000 + b"}}")
        self.assertEqual(st, 400)
        self.assertEqual(self.stub.bodies[-1], {"server": "trigpoint", "tool": "unreadable_request",
                                                "refuse": "args"})
        self.stub.bodies.clear()
        st, out, _ = self.agent.raw(b"x", headers={"Content-Length": str(5 << 20)})
        self.assertEqual(st, 413)
        self.assertEqual(self.stub.bodies[-1]["tool"], "unreadable_request")


class FirstPart(unittest.TestCase):
    """Item 5: the start BL1 looks for is the first 12 characters past any fixed public prefix."""

    def test_past_the_prefix(self):
        for tok, pre in ((bkit.canary_github_fine(), "github_pat_"), (bkit.canary_github(), "ghp_"),
                         (bkit.canary_slack(), "xoxb-")):
            self.assertEqual(first_part(tok), tok[:len(pre) + 12])
            self.assertIn(first_part(tok), variants(tok))
            r = Redactor()
            r.hold("x", tok)
            for cut in (tok[:len(pre) + 12],):             # the shorter start left with the old redactor (Amendment 6)
                out, n = r.scrub({"text": "starts " + cut + "..."})
                self.assertGreater(n, 0, cut)
                self.assertNotIn(tok[:len(pre) + 12], json.dumps(out))


class Checking(Served):
    """Items 10 and 11: a re-check of a server's list says checking from its start, and a slow one is never taken
    for a pin that doesn't match."""

    def slow_list(self, secs):
        up = self.broker.ups["github"]["up"]
        u = self.broker.ups["github"]
        self.assertTrue(bkit.wait_for(lambda: up.list_gen == u.get("gen") and not up._rechecking, 10))
        real = up.list_tools
        go = threading.Event()

        def slow(timeout=30):
            go.wait(secs)
            return real(timeout)
        up.list_tools = slow
        self.addCleanup(go.set)
        return up, go

    def status(self):
        return fsutil.read_json(os.path.join(self.bench.config["state"], "status.json"))["upstreams"]["github"]

    def test_status_says_checking_from_the_start_of_a_re_check(self):
        up, go = self.slow_list(30)
        up.list_changed_seen()
        self.assertTrue(bkit.wait_for(lambda: self.status()["state"] == "checking", 5), self.status())
        go.set()
        self.assertTrue(bkit.wait_for(lambda: self.status()["state"] == "ok", 10), self.status())

    def test_a_call_while_a_re_check_runs_long_is_refused_as_checking_not_pin(self):
        up, go = self.slow_list(30)
        up.list_changed_seen()
        j, _ = self.agent.call("github__get_me", {})
        self.assertEqual(self.stub.bodies[-1]["refuse"], "checking")
        self.assertIn("still reading it again", self.text(j))
        self.assertNotIn("pin doesn't match", self.text(j))
        go.set()

    def test_a_ran_call_whose_re_check_runs_long_is_stopped_as_checking(self):
        up, go = self.slow_list(30)

        def verdict(b):
            if not b.get("refuse"):
                up.list_changed_seen()
            return {"verdict": "ran", "call": "c-chk"}
        self.verdict = verdict
        j, _ = self.agent.call("github__get_me", {})
        self.assertEqual(self.stub.stopped, [{"call": "c-chk", "refuse": "checking"}])
        self.assertNotIn("pin doesn't match", self.text(j))
        self.assertEqual(self.bench.fake_calls(), [])
        go.set()

    def test_an_ask_waits_through_a_slow_re_check_and_runs_when_the_pin_holds(self):
        up, go = self.slow_list(8)
        self.verdict = lambda b: {"verdict": "ask", "ask": "k-slow", "line": "waiting for the owner"}
        out = {}
        t = threading.Thread(target=lambda: out.update(r=self.agent.call(
            "github__delete_repository", {"owner": "acme", "repo": "scratch"})))
        t.start()
        self.assertTrue(bkit.wait_for(lambda: self.stub.bodies, 5))
        up.list_changed_seen()                            # a re-check that takes 8 s, finding the pinned list
        time.sleep(6.5)
        self.assertEqual(self.stub.asks.get("k-slow", "waiting"), "waiting")   # never closed as pin meanwhile
        self.stub.asks["k-slow"] = "approved"
        t.join(30)
        j, _ = out["r"]
        self.assertFalse(j["result"].get("isError"), j)
        self.assertEqual([c["tool"] for c in self.bench.fake_calls()], ["delete_repository"])
        self.assertEqual(self.stub.gone_why, {})
        self.assertEqual(self.stub.stopped, [])


if __name__ == "__main__":
    unittest.main()
