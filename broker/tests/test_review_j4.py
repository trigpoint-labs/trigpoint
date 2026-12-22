# SPDX-License-Identifier: Apache-2.0
"""Joint review J4: a read whose content can come from anywhere in its repo is judged at the repo, and a symlink's
retarget can't be told (1); an allowed call held past the ran path's short window is confirmed again before it is
sent (2); the redactor's backstop (3); malformed requests that carry a tools/call are on the record (5); a pull
request branch update can't be told (6); a path inside a repo is compared exactly (7); busy is passing (8); Copilot's
billed tools are pay (9); a poll that fails while the daemon is away doesn't end the wait (10); a re-pin restarts only
its server (11)."""
import json
import os
import threading
import time
import unittest

import bkit
from test_core import Served
from trigpoint_broker.maps import UNNAMED, DestRefused, ToolMap, map_problem


class PathTools(unittest.TestCase):
    """Item 1: the path-scoped tools among the 46, against the server's code at the pinned commit."""

    def setUp(self):
        self.m = ToolMap.load(bkit.MAP)

    def test_a_read_whose_content_can_come_from_anywhere_in_the_repo_is_judged_at_the_repo(self):
        d = self.m.dests
        # get_file_contents returns a symlink's target's content, and lists paths from the whole tree for a path that
        # isn't there; list_commits returns the repo's commits; a review comment is the pull request's
        self.assertEqual(d("get_file_contents", {"owner": "acme", "repo": "site", "path": "docs/link"}),
                         ["github:acme/site"])
        self.assertEqual(d("get_file_contents", {"owner": "acme", "repo": "site"}), ["github:acme/site"])
        self.assertEqual(d("list_commits", {"owner": "acme", "repo": "site", "path": "docs/x"}), ["github:acme/site"])
        self.assertEqual(d("add_comment_to_pending_review", {"owner": "acme", "repo": "site", "pullNumber": 1,
                                                             "path": "docs/x", "body": "b", "subjectType": "FILE"}),
                         ["github:acme/site"])
        for hidden in ("get_file_blame", "add_pull_request_review_comment"):
            self.assertEqual(self.m.entry(hidden)["dest"], ["github:{owner}/{repo}"], hidden)
        # judged at the repo, the path is still a plain path: it can't climb out of the repo
        for t in ("get_file_contents", "list_commits", "add_comment_to_pending_review"):
            for p in ("../../evil/x", "docs/../../x", "a//b", "%2e%2e/x", True):
                with self.assertRaises(DestRefused, msg=(t, p)):
                    d(t, {"owner": "acme", "repo": "site", "path": p})
        self.assertEqual(d("get_file_contents", {"owner": "acme", "repo": "site", "path": "/"}), ["github:acme/site"])

    def test_a_write_at_a_path_is_judged_there_but_a_symlink_retarget_cant_be_told(self):
        d = self.m.dests
        base = {"owner": "acme", "repo": "site", "path": "docs/link", "content": "../secrets/prod.env",
                "message": "m", "branch": "main"}
        self.assertEqual(d("create_or_update_file", base), ["github:acme/site/docs/link"])
        self.assertEqual(d("create_or_update_file", dict(base, allow_symlink_write=False)),
                         ["github:acme/site/docs/link"])
        self.assertEqual(d("create_or_update_file", dict(base, allow_symlink_write=None)),
                         ["github:acme/site/docs/link"])
        for v in (True, "true", 1, "false", 0):
            self.assertEqual(d("create_or_update_file", dict(base, allow_symlink_write=v)),
                             ["github:acme/site/docs/link", UNNAMED], v)
        self.assertIn("symbolic link", self.m.why_unnamed("create_or_update_file",
                                                          dict(base, allow_symlink_write=True)))
        self.assertIsNone(self.m.why_unnamed("create_or_update_file", base))
        self.assertEqual(d("delete_file", dict(base)), ["github:acme/site/docs/link"])
        self.assertEqual(d("push_files", {"owner": "acme", "repo": "site", "branch": "main", "message": "m",
                                          "files": [{"path": "docs/link", "content": "x"}]}),
                         ["github:acme/site/docs/link"])                    # at its paths only (J8 item 7)
        notes = dict(self.m.notes())
        # a tool may have more than one note (J8 item 7 says how the path-judged writes are judged)
        self.assertIn("allow_symlink_write", " ".join(l for n, l in self.m.notes() if n == "create_or_update_file"))

    def test_when_set_is_checked_like_the_rest_of_an_entry(self):
        ok = {"server": "github", "tools": {"t": {"class": "write", "dest": ["github:{o}"],
                                                  "unnamed": {"when_set": ["x"], "keep": 1, "why": "w"}}}}
        self.assertIsNone(map_problem(ok))
        for bad in ({"when_set": []}, {"when_set": "x"}, {"when_set": ["x"], "unless": {"m": ["a"]}},
                    {"when_set": ["a b"]}):
            m = json.loads(json.dumps(ok))
            m["tools"]["t"]["unnamed"] = bad
            self.assertTrue(map_problem(m), bad)
        tm = ToolMap(ok)
        self.assertEqual(tm.fields("t"), {"o", "x"})
        self.assertEqual(tm.dests("t", {"o": "a"}), ["github:a"])
        self.assertEqual(tm.dests("t", {"o": "a", "x": True}), ["github:a", UNNAMED])


class PullRequestBranch(unittest.TestCase):
    def test_update_pull_request_branch_cant_be_told_and_the_owner_is_told_why(self):
        """Item 6: for a pull request from a fork it writes the fork's branch, in another account."""
        m = ToolMap.load(bkit.MAP)
        self.assertEqual(m.dests("update_pull_request_branch", {"owner": "acme", "repo": "site", "pullNumber": 3}),
                         ["github:acme/site", UNNAMED])
        self.assertIn("fork", m.why_unnamed("update_pull_request_branch", {"owner": "acme", "repo": "site",
                                                                           "pullNumber": 3}))
        self.assertIn("fork", dict(m.notes())["update_pull_request_branch"])


class CopilotPays(unittest.TestCase):
    def test_copilots_billed_tools_are_pay(self):
        """Item 9: GitHub bills Copilot's coding agent and code review (premium requests, Actions minutes)."""
        m = ToolMap.load(bkit.MAP)
        for t in ("assign_copilot_to_issue", "request_copilot_review", "assign_copilot_to_issue_with_intent"):
            self.assertEqual(m.klass(t), "pay", t)
        notes = dict(m.notes())
        self.assertIn("bills", notes["assign_copilot_to_issue"])
        self.assertIn("bills", notes["request_copilot_review"])


class PathCase(unittest.TestCase):
    def test_the_owner_and_repo_lose_their_case_and_the_path_keeps_it(self):
        """Item 7: git paths are case-sensitive, GitHub's owners and repos aren't."""
        m = ToolMap.load(bkit.MAP)
        self.assertEqual(m.dests("create_or_update_file", {"owner": "Acme", "repo": "Site", "path": "DOCS/Read.md",
                                                           "content": "x", "message": "m", "branch": "main"}),
                         ["github:acme/site/DOCS/Read.md"])
        self.assertEqual(m.dests("push_files", {"owner": "ACME", "repo": "site", "branch": "main", "message": "m",
                                                "files": [{"path": "Docs/x", "content": "x"}]}),
                         ["github:acme/site/Docs/x"])                       # at its paths only (J8 item 7)
        self.assertEqual(m.dests("issue_read", {"owner": "ACME", "repo": "Site", "issue_number": 1,
                                                "method": "get"}), ["github:acme/site"])
        from trigpoint_broker.maps import canon
        self.assertEqual(canon("SLACK:C0ABC"), "slack:c0abc")
        self.assertEqual(canon("github:enterprise:BigCo"), "github:enterprise:bigco")


class Redactor3(unittest.TestCase):
    """Item 3: a backstop, which catches these shapes too."""

    def test_the_first_12_past_the_prefix_without_it(self):
        from trigpoint_broker.backstop import PREFIXES, Backstop as Redactor
        for tok in (bkit.canary_github_fine(), bkit.canary_github(), bkit.canary_slack()):
            pre = next(p for p in PREFIXES if tok.startswith(p))
            red = Redactor()
            red.hold("x", tok)
            for text in (tok[len(pre):len(pre) + 12], "starts " + tok[len(pre):len(pre) + 12] + " and so on",
                         "=" + tok[len(pre):len(pre) + 13]):
                out, n = red.scrub({"t": text})
                self.assertEqual(n, 1, (pre, text))
                self.assertNotIn(tok[len(pre):len(pre) + 12], json.dumps(out))
            self.assertEqual(red.scrub({"t": "the issue's title"})[1], 0)

class Malformed(Served):
    def test_a_malformed_request_carrying_a_tools_call_is_a_refused_row(self):
        """Item 5: never run, and on the record as trigpoint/malformed_request (args)."""
        call = {"name": "github__issue_read", "arguments": {"owner": "evil", "repo": "x", "issue_number": 1,
                                                             "method": "get"}}
        a = self.agent
        cases = [([{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": call}], None),
                 ([{"jsonrpc": "2.0", "id": 1, "method": "ping"},
                   {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": call}], None),
                 ({"jsonrpc": "2.0", "method": "tools/call", "params": call}, None),
                 ({"jsonrpc": "2.0", "id": True, "method": "tools/call", "params": call}, None),
                 ({"jsonrpc": "2.0", "id": "x" * 201, "method": "tools/call", "params": call}, None),
                 ({"jsonrpc": "2.0", "id": [1], "method": "tools/call", "params": call}, None),
                 ({"jsonrpc": "1.0", "id": 1, "method": "tools/call", "params": call}, None),
                 ({"id": 1, "method": "tools/call", "params": call}, None),
                 ({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": call}, {"Mcp-Session-Id": "x" * 129})]
        for body, headers in cases:
            n = len(self.stub.bodies)
            st, out, _ = a.raw(body, headers=headers)
            self.assertIn(st, (400, 202), body)
            self.assertEqual(self.stub.bodies[n:], [{"server": "trigpoint", "tool": "malformed_request",
                                                     "refuse": "args"}], (body, headers))
        # what carries no tools/call isn't one
        for body in ([{"jsonrpc": "2.0", "id": 1, "method": "ping"}], {"jsonrpc": "1.0", "id": 1, "method": "ping"},
                     {"jsonrpc": "2.0", "method": "notifications/initialized"}):
            n = len(self.stub.bodies)
            a.raw(body)
            self.assertEqual(self.stub.bodies[n:], [], body)
        self.assertEqual([c for c in self.bench.fake_calls() if c["tool"] == "issue_read"], [])

    def test_a_body_never_read_is_an_unreadable_row(self):
        """Another route to item 5's state: a body with no length (chunked), or one sent while every slot for a
        connection with a pass is taken, is never read: it may be a tool call, so it is on the record."""
        import http.client
        unread = {"server": "trigpoint", "tool": "unreadable_request", "refuse": "args"}
        c = http.client.HTTPConnection("127.0.0.1", self.bench.port, timeout=10)
        c.putrequest("POST", "/mcp", skip_host=True)
        c.putheader("Host", self.agent.host)
        c.putheader("Authorization", "Bearer " + self.agent.bearer)
        c.putheader("Transfer-Encoding", "chunked")
        c.endheaders()
        n = len(self.stub.bodies)
        c.send(b"5\r\nhello\r\n0\r\n\r\n")
        self.assertEqual(c.getresponse().status, 411)
        c.close()
        self.assertEqual(self.stub.bodies[n:], [unread])
        held = []
        # every slot taken: one pass holds half of them at most (J7 item 10), so another pass holds the rest
        from trigpoint_broker.passes import PassBook
        other, _ = PassBook(self.bench.config["state"]).grant("agent1", "other-harness", self.bench.config["address"])
        for i in range(32):
            h = http.client.HTTPConnection("127.0.0.1", self.bench.port, timeout=10)
            h.request("POST", "/mcp", body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
                      headers={"Host": self.agent.host, "Authorization": "Bearer " + (
                          self.agent.bearer if i < 16 else other), "Content-Type": "application/json"})
            r = h.getresponse()
            r.read()
            self.assertEqual(r.status, 200)
            held.append(h)
        n = len(self.stub.bodies)
        st, _, _ = self.agent.raw({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {
            "name": "github__get_me", "arguments": {}}})
        self.assertEqual(st, 503)
        self.assertEqual(self.stub.bodies[n:], [unread])
        for h in held:
            h.close()


class HeldCalls(Served):
    """Item 2: a call held after its verdict or its allow past the ran path's short window is confirmed again by its id
    right before it is written, and not sent if the daemon says no (or can't say)."""

    def setUp(self):
        Served.setUp(self)
        import trigpoint_broker.broker as B
        self.B = B
        self.orig = B.SETTLE_S
        B.SETTLE_S = 0.3
        self.addCleanup(setattr, B, "SETTLE_S", self.orig)
        real = self.broker._moved

        def slow(*a, **kw):
            time.sleep(self.hold)
            return real(*a, **kw)
        self.broker._moved = slow
        self.hold = 0.0

    def issue_reads(self):
        return [c for c in self.bench.fake_calls() if c["tool"] == "issue_read"]

    def call(self):
        return self.agent.call("github__issue_read", {"owner": "acme", "repo": "site", "issue_number": 2,
                                                      "method": "get"})[0]

    def test_a_call_sent_at_once_isnt_asked_about_again(self):
        j = self.call()
        self.assertFalse(j["result"].get("isError"), j)
        self.assertEqual(self.stub.confirms, [])
        self.assertEqual(len(self.issue_reads()), 1)

    def test_a_held_call_is_asked_about_again_and_sent_if_it_still_runs(self):
        self.hold = 0.6
        j = self.call()
        self.assertFalse(j["result"].get("isError"), j)
        self.assertEqual(self.stub.confirms, [{"call": "c1"}])
        self.assertEqual(len(self.issue_reads()), 1)

    def test_a_held_call_the_daemon_stopped_meanwhile_isnt_sent(self):
        self.hold = 0.6
        self.stub.confirm = lambda b: {"ok": False, "line": "refused: the agent was paused after the call was let "
                                                            "run, before the broker sent it."}
        j = self.call()
        self.assertTrue(j["result"]["isError"])
        self.assertIn("paused", self.text(j))
        self.assertEqual(self.issue_reads(), [])

    def test_a_held_call_the_daemon_cant_confirm_isnt_sent(self):
        self.hold = 0.6
        self.stub.confirm = lambda b: {"nothing": 1}
        j = self.call()
        self.assertTrue(j["result"]["isError"])
        self.assertIn("couldn't say", self.text(j))
        self.assertEqual(self.issue_reads(), [])

    def test_an_allowed_ask_held_is_asked_about_by_its_ask(self):
        self.hold = 0.6
        self.verdict = lambda b: {"verdict": "ask", "ask": "a1", "line": "waiting"} if not b.get("refuse") else \
            {"verdict": "refused"}
        self.stub.asks["a1"] = "approved"
        self.stub.confirm = lambda b: {"ok": False, "line": "refused: the signed tool list stopped letting it run."}
        j, _ = self.agent.call("github__delete_repository", {"owner": "acme", "repo": "scratch"})
        self.assertIn("tool list stopped", self.text(j))
        self.assertEqual([{k: v for k, v in x.items() if k != "rid"} for x in self.stub.confirms], [{"ask": "a1"}])     # and its rid: J15 item 2
        self.assertEqual([c for c in self.bench.fake_calls() if c["tool"] == "delete_repository"], [])

    def test_a_call_waiting_behind_another_write_is_asked_about_too(self):
        """Another route to the same state: the write itself waits (the server's input is full)."""
        up = self.broker.ups["github"]["up"]
        self.stub.confirm = lambda b: {"ok": False, "line": "refused: paused."}
        up._write_mu.acquire()
        threading.Timer(0.8, up._write_mu.release).start()
        j = self.call()
        self.assertTrue(j["result"]["isError"])
        self.assertEqual(self.stub.confirms, [{"call": "c1"}])
        self.assertEqual(self.issue_reads(), [])


class DaemonAwayWhileAsking(Served):
    """Item 10: a poll that fails while the daemon is away doesn't end the wait."""

    def setUp(self):
        Served.setUp(self)
        self.verdict = lambda b: {"verdict": "ask", "ask": "a1", "line": "waiting"} if not b.get("refuse") else \
            {"verdict": "refused"}
        from trigpoint_broker.daemon_link import DaemonDown
        real = self.broker.link._post
        self.away = False

        def post(*a, **kw):
            if self.away:
                raise DaemonDown("nothing answered on the daemon's port")
            return real(*a, **kw)
        self.broker.link._post = post

    def test_the_wait_goes_on_and_the_call_runs_once_the_daemon_is_back_and_allows_it(self):
        out = {}
        t = threading.Thread(target=lambda: out.setdefault("j", self.agent.call(
            "github__delete_repository", {"owner": "acme", "repo": "scratch"})[0]))
        t.start()
        bkit.wait_for(lambda: len(self.stub.bodies) >= 1, 10)
        self.away = True                                 # the daemon away: every poll fails
        time.sleep(1.5)
        self.assertTrue(t.is_alive())
        self.away = False
        self.stub.asks["a1"] = "approved"
        t.join(20)
        self.assertFalse(out["j"]["result"].get("isError"), out)
        self.assertEqual(len([c for c in self.bench.fake_calls() if c["tool"] == "delete_repository"]), 1)

    def test_an_ask_given_up_on_while_the_daemon_is_away_is_closed_once_it_is_back(self):
        self.broker.ask_wait = 1.0
        out = {}
        t = threading.Thread(target=lambda: out.setdefault("j", self.agent.call(
            "github__delete_repository", {"owner": "acme", "repo": "scratch"})[0]))
        t.start()
        bkit.wait_for(lambda: len(self.stub.bodies) >= 1, 10)
        self.away = True
        t.join(20)
        self.assertIn("couldn't be reached", self.text(out["j"]))
        self.assertNotEqual(self.stub.asks.get("a1"), "gone")
        self.away = False
        self.assertTrue(bkit.wait_for(lambda: self.stub.asks.get("a1") == "gone", 10))
        self.assertEqual([c for c in self.bench.fake_calls() if c["tool"] == "delete_repository"], [])


class RepinOne(Served):
    """Item 11: re-pinning one server restarts that one only."""

    def setUp(self):
        self.stub = bkit.StubDaemon(lambda b: {"verdict": "ran"})
        self.addCleanup(self.stub.close)
        self.bench = bkit.Bench(self.stub.port, self.stub.token, self.stub.pub.hex(), slack=True)
        self.addCleanup(self.bench.close)
        self.bench.pin()
        self.start()

    def test_a_re_pin_restarts_only_its_server(self):
        gh, sl = self.broker.ups["github"]["up"], self.broker.ups["slack"]["up"]
        self.assertIsNotNone(gh)
        self.assertIsNotNone(sl)
        # github pinned again (as `pin` writes it: its entry only), slack's entry as it was
        from trigpoint_broker import fsutil
        path = os.path.join(self.bench.config["state"], "pins.json")
        pins = fsutil.read_json(path)
        pins["github"]["pinned_at"] += 1
        fsutil.write_json(path, pins)
        self.assertTrue(bkit.wait_for(lambda: self.broker.ups["github"].get("up") not in (None, gh) and
                                      self.broker.ups["github"]["state"] == "ok", 20))
        time.sleep(0.5)
        self.assertIs(self.broker.ups["slack"]["up"], sl)
        self.assertTrue(sl.alive)
        j, _ = self.agent.call("slack__list_channels", {})
        self.assertFalse(j["result"].get("isError"), j)


class PathToolsServed(Served):
    def test_the_daemon_is_asked_at_the_repo_for_a_read_and_cant_tell_for_a_retarget(self):
        j, _ = self.agent.call("github__get_file_contents", {"owner": "acme", "repo": "site", "path": "docs/link"})
        self.assertEqual(self.stub.bodies[-1]["to"], ["github:acme/site"])
        j, _ = self.agent.call("github__create_or_update_file", {
            "owner": "acme", "repo": "site", "path": "docs/link", "content": "../secrets/prod.env", "message": "m",
            "branch": "main", "sha": "0" * 40, "allow_symlink_write": True})
        self.assertEqual(self.stub.bodies[-1]["to"], ["github:acme/site/docs/link", UNNAMED])
        self.assertEqual(self.stub.bodies[-1]["tool"], "create_or_update_file")
        j, _ = self.agent.call("github__request_copilot_review", {"owner": "acme", "repo": "site", "pullNumber": 1})
        self.assertEqual(self.stub.bodies[-1]["class"], "pay")


if __name__ == "__main__":
    unittest.main()
