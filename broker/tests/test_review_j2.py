# SPDX-License-Identifier: Apache-2.0
"""Joint review J2: a call is never judged on fields its server ignores (1), a list change during a server's first
listing is checked (2), a call the broker stops after the daemon's verdict is that one call marked stopped (3), the
login's own account (4), resources/read on the record (6), and a request id used twice at once (7)."""
import contextlib
import io
import json
import os
import threading
import time
import unittest

import bkit
from test_core import Served
from trigpoint_broker import cli
from trigpoint_broker.maps import UNNAMED, DestRefused, ToolMap, map_problem
from trigpoint_broker.upstream import NotSent

# every tool of the shipped GitHub map that acts on an ID, a node or the login's own account for some of its calls,
# as the audit of GitHub's server at the pinned commit found (J2 item 1): a map built again must still say so
AUDITED_UNNAMED = {"pull_request_review_write", "resolve_review_thread", "unresolve_review_thread",
                   "discussion_comment_write", "sub_issue_write", "add_sub_issue", "projects_get",
                   "projects_write",                     # update_project_items (J3 item 6)
                   "create_or_update_file",              # allow_symlink_write (J4 item 1)
                   "update_pull_request_branch",         # a fork's head branch (J4 item 6)
                   "issue_read"}                         # get_sub_issues, get_parent (J22 generalist G-M1)
AUDITED_ACCOUNT = {"fork_repository", "create_repository"}


class MapUnnamed(unittest.TestCase):
    def setUp(self):
        self.m = ToolMap.load(bkit.MAP)

    def test_a_method_that_acts_by_id_is_judged_as_a_place_that_cant_be_named(self):
        d = self.m.dests
        pr = {"owner": "acme", "repo": "site", "pullNumber": 1, "threadId": "PRRT_other"}
        for method in ("resolve_thread", "unresolve_thread", "RESOLVE_THREAD", " create", "", None, 5, ["create"]):
            self.assertEqual(d("pull_request_review_write", dict(pr, method=method)), [UNNAMED], method)
        self.assertEqual(d("pull_request_review_write", {k: v for k, v in pr.items()}), [UNNAMED])  # no method
        for method in ("create", "submit_pending", "delete_pending"):
            self.assertEqual(d("pull_request_review_write", dict(pr, method=method)), ["github:acme/site"])
        # the owner/repo the server ignores is never judged, and needn't be plain
        self.assertEqual(d("pull_request_review_write", {"method": "resolve_thread", "owner": "a/b", "threadId": "x"}),
                         [UNNAMED])
        self.assertEqual(d("resolve_review_thread", {"threadID": "PRRT_x"}), [UNNAMED])
        self.assertEqual(d("unresolve_review_thread", {"threadID": "PRRT_x"}), [UNNAMED])
        dc = {"owner": "acme", "repo": "site", "commentNodeID": "DC_x", "body": "b"}
        for method in ("update", "delete", "mark_answer", "unmark_answer", "Update"):
            self.assertEqual(d("discussion_comment_write", dict(dc, method=method)), [UNNAMED], method)
        for method in ("add", "reply"):
            self.assertEqual(d("discussion_comment_write", dict(dc, method=method)), ["github:acme/site"])
        with self.assertRaises(DestRefused):
            d("discussion_comment_write", {"method": "add", "body": "b"})       # add and reply name their repo
        self.assertEqual(d("projects_get", {"method": "get_project_view", "owner": "acme", "view_id": "PVTV_x"}),
                         [UNNAMED])
        self.assertEqual(d("projects_get", {"method": "get_project_status_update", "status_update_id": "x"}),
                         [UNNAMED])
        self.assertEqual(d("projects_get", {"method": "get_project", "owner": "acme", "project_number": 1}),
                         ["github:acme"])

    def test_a_sub_issue_named_by_id_is_judged_with_its_parent(self):
        d = self.m.dests
        si = {"owner": "acme", "repo": "site", "issue_number": 1, "sub_issue_id": 999999}
        for method in ("add", "ADD", "Add "):
            self.assertEqual(d("sub_issue_write", dict(si, method=method, replace_parent=True)),
                             ["github:acme/site", UNNAMED], method)
        self.assertEqual(d("add_sub_issue", si), ["github:acme/site", UNNAMED])
        for method in ("remove", "reprioritize"):
            self.assertEqual(d("sub_issue_write", dict(si, method=method)), ["github:acme/site"])
        with self.assertRaises(DestRefused):
            d("sub_issue_write", dict(si, method="add", owner=None))           # the parent's repo is still judged

    def test_the_logins_own_account_is_named_by_the_owner_or_the_call_is_refused(self):
        d = self.m.dests
        for args in ({"owner": "acme", "repo": "site"}, {"owner": "acme", "repo": "site", "organization": ""}):
            with self.assertRaises(DestRefused) as e:
                d("fork_repository", args)
            self.assertIn("the login's own account", str(e.exception))
            self.assertEqual(d("fork_repository", args, "Me"), ["github:acme/site", "github:me/site"])
        self.assertEqual(d("fork_repository", {"owner": "acme", "repo": "site", "organization": "ev"}, "me"),
                         ["github:acme/site", "github:ev/site"])
        with self.assertRaises(DestRefused) as e:
            d("create_repository", {"name": "notes"})
        self.assertIn("name organization", str(e.exception))
        self.assertEqual(d("create_repository", {"name": "notes"}, "me"), ["github:me/notes"])
        self.assertEqual(d("create_repository", {"name": "notes", "organization": "acme"}, "me"), ["github:acme/notes"])

    def test_the_audit_is_in_the_shipped_map(self):
        un = {n for n, e in self.m.tools.items() if e.get("unnamed")}
        self.assertEqual(un, AUDITED_UNNAMED)
        acct = {n for n, e in self.m.tools.items() if any("|@account}" in t for t in e.get("dest") or [])}
        self.assertEqual(acct, AUDITED_ACCOUNT)
        # a hidden tool's notes are shown once it is served (J3 method change): read with every entry served
        served = ToolMap(dict(self.m.data, tools={n: {k: v for k, v in e.items() if k != "hide"}
                                                  for n, e in self.m.tools.items()}))
        noted = {n for n, _ in served.notes()}
        self.assertTrue(AUDITED_UNNAMED | AUDITED_ACCOUNT <= noted)
        with open(bkit.FIXTURE) as f:
            self.assertEqual(self.m.fit(json.load(f)["tools"]), [])

    def test_unnamed_is_checked_like_the_rest_of_a_map(self):
        good = {"server": "github", "tools": {"a": {"class": "write", "dest": ["github:{owner}"],
                                                    "unnamed": {"unless": {"method": ["x"]}, "keep": 1, "why": "w"}}}}
        self.assertIsNone(map_problem(good))
        for un in ([], {"unless": []}, {"unless": {"method": []}}, {"unless": {"method": "x"}},
                   {"unless": {"method": [1]}}, {"unless": {"a b": ["x"]}}, {"keep": 2}, {"why": 3}, {"other": 1}):
            bad = json.loads(json.dumps(good))
            bad["tools"]["a"]["unnamed"] = un
            self.assertTrue(map_problem(bad), un)
        m = ToolMap(good)
        self.assertEqual(m.fit([{"name": "a", "inputSchema": {"properties": {"owner": {}}}}]),
                         ["a's map names the field method, which its schema doesn't"])


class Unnamed(Served):
    """Through the broker: the daemon is asked about the place that can't be named, never the ignored owner/repo."""

    def test_resolve_thread_is_judged_as_unnamed_and_told_why(self):
        self.verdict = lambda b: {"verdict": "refused", "line": "refused: github/pull_request_review_write may not "
                                                                "touch %s." % b.get("to")}
        j, _ = self.agent.call("github__pull_request_review_write", {
            "method": "resolve_thread", "owner": "acme", "repo": "site", "pullNumber": 1,
            "threadId": "PRRT_kwDO_OTHER_ORG_PRIVATE_REPO"})
        self.assertEqual(self.stub.bodies[-1]["to"], [UNNAMED])
        self.assertIn("threadId names, wherever it is", self.text(j))
        j, _ = self.agent.call("github__sub_issue_write", {"method": "add", "owner": "acme", "repo": "site",
                                                           "issue_number": 1, "sub_issue_id": 999999,
                                                           "replace_parent": True})
        self.assertEqual(self.stub.bodies[-1]["to"], ["github:acme/site", UNNAMED])
        self.assertEqual(self.bench.fake_calls(), [])

    def test_fork_and_create_repository_with_no_organization_are_refused_and_say_why(self):
        for name, args in (("fork_repository", {"owner": "acme", "repo": "site"}),
                           ("create_repository", {"name": "notes"})):
            j, _ = self.agent.call("github__" + name, args)
            self.assertTrue(j["result"]["isError"])
            self.assertEqual(self.stub.bodies[-1]["refuse"], "dest")
            self.assertIn("the login's own account", self.text(j))
        self.assertEqual(self.bench.fake_calls(), [])


class Account(Served):
    """With the login's own account named in the config, a call that names none is judged there."""

    def setUp(self):
        self.stub = bkit.StubDaemon(lambda b: self.verdict(b))
        self.addCleanup(self.stub.close)
        self.bench = bkit.Bench(self.stub.port, self.stub.token, self.stub.pub.hex())
        self.addCleanup(self.bench.close)
        self.bench.config["upstreams"]["github"]["account"] = "The-Login"
        self.bench.write_config()
        self.bench.pin()
        self.start()

    def test_the_account_the_owner_names(self):
        self.agent.call("github__fork_repository", {"owner": "acme", "repo": "site"})
        self.assertEqual(self.stub.bodies[-1]["to"], ["github:acme/site", "github:the-login/site"])
        self.agent.call("github__create_repository", {"name": "notes"})
        self.assertEqual(self.stub.bodies[-1]["to"], ["github:the-login/notes"])

    def test_pin_and_status_show_the_notes(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["pin", "github", "--yes", "--config", self.bench.config_path])
        text = out.getvalue()
        m = ToolMap.load(self.bench.config["upstreams"]["github"]["map"])
        for n in sorted(AUDITED_UNNAMED | AUDITED_ACCOUNT):
            if m.hidden(n):
                self.assertNotIn("    %s: " % n, text, n)    # hidden: never served, so nothing to say of it
            else:
                self.assertIn("    %s: " % n, text, n)
        self.assertIn("the login's own account, as the config names it: The-Login", text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["status", "--config", self.bench.config_path])
        self.assertIn("    pull_request_review_write: resolve_thread", out.getvalue())


class StartupListChanged(Served):
    """J2 item 2: a server that says its list changed during its first listing is listed again; calls run, and status
    never says ok while they would be refused."""
    mode = "lc-before-list"

    def test_a_list_change_during_the_first_listing_is_checked(self):
        u = self.broker.ups["github"]
        self.assertTrue(bkit.wait_for(lambda: u["up"].list_gen == u.get("gen"), 10), (u["up"].list_gen, u.get("gen")))
        j, _ = self.agent.call("github__get_me", {})
        self.assertFalse(j["result"].get("isError"), j)
        self.assertEqual([c["tool"] for c in self.bench.fake_calls()], ["get_me"])

    def test_status_says_checking_while_the_list_is_read_again(self):
        u = self.broker.ups["github"]
        up = u["up"]
        # the re-check the server's own start asked for is over first, so nothing races this one (J3 item 13)
        self.assertTrue(bkit.wait_for(lambda: up.list_gen == u.get("gen") and not up._rechecking, 10))
        real = up.list_tools
        go = threading.Event()
        up.list_tools = lambda timeout=30: (go.wait(30), real(timeout))[1]   # a re-check held until the test says
        try:
            up.list_changed_seen()
            # written by the broker itself as the re-check starts (J3 item 10), never by the test
            path = os.path.join(self.bench.config["state"], "status.json")
            self.assertTrue(bkit.wait_for(
                lambda: fsutil_read(path)["upstreams"]["github"]["state"] == "checking", 10))
        finally:
            go.set()
            up.list_tools = real
        self.assertTrue(bkit.wait_for(lambda: up.list_gen == u.get("gen"), 10))


class StartupListChangedAfter(StartupListChanged):
    mode = "lc-after-list"


def fsutil_read(p):
    with open(p) as f:
        return json.load(f)


class StoppedAfterVerdict(Served):
    """J2 item 3: a call the broker stops after the daemon's verdict is that one call, marked stopped by the id the
    daemon gave: no second check, no second row."""

    def refusals(self):
        return [b for b in self.stub.bodies if b.get("refuse")]

    def test_a_ran_call_whose_list_changed_during_the_check_is_marked_stopped(self):
        up = self.broker.ups["github"]["up"]
        changed = json.loads(json.dumps(up.tools))
        changed[0]["description"] += " Changed."

        def verdict(b):
            up.list_tools = lambda timeout=30: changed
            up.list_changed_seen()
            return {"verdict": "ran", "call": "call-1"}
        self.verdict = verdict
        j, _ = self.agent.call("github__get_me", {})
        self.assertIn("pin doesn't match", self.text(j))
        self.assertEqual(self.refusals(), [])
        self.assertEqual(self.stub.stopped, [{"call": "call-1", "refuse": "pin"}])
        self.assertEqual(self.bench.fake_calls(), [])

    def test_a_ran_call_whose_server_restarted_is_marked_stopped(self):
        first = self.broker.ups["github"]["up"]

        def verdict(b):
            if not b.get("refuse"):
                self.broker.start_upstream("github")
            return {"verdict": "ran", "call": "call-2"}
        self.verdict = verdict
        j, _ = self.agent.call("github__get_me", {})
        self.assertIn("restarted while the call waited", self.text(j))
        self.assertIsNot(self.broker.ups["github"]["up"], first)
        self.assertEqual(self.refusals(), [])
        self.assertEqual(self.stub.stopped, [{"call": "call-2", "refuse": "down"}])

    def test_a_call_that_couldnt_be_written_is_marked_stopped(self):
        up = self.broker.ups["github"]["up"]

        def never(*a, **k):
            raise NotSent("the server isn't running")
        up.call = never
        self.verdict = lambda b: {"verdict": "ran", "call": "call-3"}
        j, _ = self.agent.call("github__get_me", {})
        self.assertIn("wasn't sent", self.text(j))
        self.assertEqual(self.stub.stopped, [{"call": "call-3", "refuse": "down"}])
        self.assertEqual(self.refusals(), [])

    def test_an_ask_whose_server_restarted_while_it_waited_is_closed_not_allowed_then_stopped(self):
        first = self.broker.ups["github"]["up"]
        self.verdict = lambda b: {"verdict": "ask", "ask": "k1", "line": "waiting for the owner"}
        out = {}
        t = threading.Thread(target=lambda: out.update(r=self.agent.call(
            "github__delete_repository", {"owner": "acme", "repo": "scratch"})))
        t.start()
        self.assertTrue(bkit.wait_for(lambda: self.stub.bodies, 5))
        self.broker.start_upstream("github")
        self.assertIsNot(self.broker.ups["github"]["up"], first)
        t.join(20)
        self.assertIn("restarted while the call waited", self.text(out["r"][0]))
        self.assertEqual((self.stub.asks.get("k1"), self.stub.gone_why.get("k1")), ("gone", "down"))
        self.stub.asks["k1"] = "approved"                 # an allow after that is never taken
        time.sleep(0.5)
        self.assertEqual((self.refusals(), self.stub.stopped, self.bench.fake_calls()), ([], [], []))

    def test_an_allowed_ask_whose_server_moved_after_the_allow_is_marked_stopped(self):
        self.verdict = lambda b: {"verdict": "ask", "ask": "k2", "line": "waiting for the owner"}
        self.stub.asks["k2"] = "approved"
        real = self.broker._moved
        n = [0]

        def moved(*a, **k):
            n[0] += 1
            if n[0] == 1:
                return real(*a, **k)                           # before the look that takes the allow: still the same
            return ("down", "github restarted while the call waited, so it wasn't sent: make it again."), None
        self.broker._moved = moved
        j, _ = self.agent.call("github__delete_repository", {"owner": "acme", "repo": "scratch"})
        self.assertIn("restarted while the call waited", self.text(j))
        # with the call's request id since J15 item 2
        self.assertEqual([{k: v for k, v in x.items() if k != "rid"} for x in self.stub.stopped], [{"ask": "k2", "refuse": "down"}])
        self.assertIsInstance(self.stub.stopped[0].get("rid"), str)
        self.assertEqual((self.refusals(), self.bench.fake_calls()), ([], []))


class ResourcesRead(Served):
    """J2 item 6: resources/read is on the record, refused."""

    def test_resources_read_is_a_refused_row(self):
        st, j, _ = self.agent.rpc("resources/read", {"uri": "repo://acme/site/contents/README.md"})
        self.assertEqual(j["error"]["code"], -32601)
        self.assertEqual(self.stub.bodies[-1], {"server": "trigpoint", "tool": "read_resource", "refuse": "unknown"})
        st, j, _ = self.agent.rpc("resources/list")
        self.assertEqual(j["result"], {"resources": []})
        self.assertEqual(len(self.stub.bodies), 1)


class DuplicateIds(Served):
    """J2 item 7: two calls in flight under one request id are both cancelled by a cancel naming it."""

    def test_both_calls_under_one_id_stay_cancellable(self):
        import socket
        aid = iter(("d1", "d2"))
        self.verdict = lambda b: {"verdict": "ask", "ask": next(aid), "line": "waiting for the owner"}
        socks = []
        for repo in ("one", "two"):
            body = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {
                "name": "github__delete_repository", "arguments": {"owner": "acme", "repo": repo}}}).encode()
            s = socket.create_connection(("127.0.0.1", self.bench.port), timeout=5)
            self.addCleanup(s.close)
            s.sendall(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nAuthorization: Bearer %s\r\n"
                      b"Accept: application/json\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (
                          self.bench.port, self.agent.bearer.encode(), len(body)) + body)
            socks.append(s)
            self.assertTrue(bkit.wait_for(lambda: len(self.stub.bodies) == len(socks), 5))
        self.agent.raw({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 9}})
        self.assertTrue(bkit.wait_for(lambda: self.stub.asks.get("d1") == "gone" and
                                      self.stub.asks.get("d2") == "gone", 5), self.stub.asks)
        self.assertEqual(self.bench.fake_calls(), [])


if __name__ == "__main__":
    unittest.main()
