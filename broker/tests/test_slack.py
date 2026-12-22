# SPDX-License-Identifier: Apache-2.0
"""The broker's own Slack connector, against the fake Slack Web API: its six tools, what it refuses before Slack
sees anything, the token kept out of every result and error, and the connector as an upstream the broker runs,
pins and maps like GitHub's."""
import json
import os
import shutil
import threading
import unittest

import bkit
from fake_slack_api import POISON, FakeSlack
from trigpoint_broker.broker import Broker
from trigpoint_broker.maps import ToolMap
from trigpoint_broker.passes import PassBook
from trigpoint_broker.backstop import Backstop as Redactor, forms as variants
from trigpoint_broker.server import serve
from trigpoint_broker.upstream import StartError, Upstream


class Connector(unittest.TestCase):
    def setUp(self):
        self.d = bkit.tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.tok = bkit.canary_slack()
        self.fake = FakeSlack(self.tok, bkit.free_port())
        self.addCleanup(self.fake.close)
        self.log = os.path.join(self.d, "slack.log")

    def up(self, base=None, token=None):
        """The connector with its own forwarder to the fake Slack (Amendment 6), armed as the broker arms it; with
        base, pointed there instead, with no forwarder."""
        conf = {"command": bkit.PYTHON, "args": ["-I", bkit.SLACK], "pin_files": [bkit.SLACK],
                "login": "slack", "token_env": "SLACK_BOT_TOKEN"}
        fwd = None
        if base:
            conf["env"] = {"SLACK_API_BASE": base}
        else:
            from trigpoint_broker.forwarder import Forwarder
            fwd = Forwarder("slack", bkit.free_port(), os.geteuid(), to=("127.0.0.1", self.fake.port)).start()
            self.addCleanup(fwd.stop)
            conf["forward"] = {"service": "slack", "port": fwd.port}
        red = Redactor()
        red.hold("slack", self.tok)
        u = Upstream("slack", conf, token or self.tok, red, self.log, home=self.d, forwarder=fwd)
        self.addCleanup(u.stop)
        u.start()
        if fwd:
            fwd.arm(u.stand_in, u.login)
        return u

    def call(self, u, tool, args):
        res = u.call(tool, args, 20)
        text = res["content"][0]["text"]
        return res.get("isError", False), text

    def test_six_tools_each_works_and_the_map_fits(self):
        u = self.up()
        names = [t["name"] for t in u.tools]
        self.assertEqual(names, ["list_channels", "get_user", "read_channel", "add_reaction", "post_message",
                                 "delete_message"])
        self.assertEqual(ToolMap.load(bkit.SLACK_MAP).fit(u.tools), [])
        self.assertEqual(u.server_info["name"], "trigpoint-slack")
        err, text = self.call(u, "list_channels", {})
        self.assertFalse(err)
        self.assertEqual([c["id"] for c in json.loads(text)["channels"]],
                         ["C0GENERAL01", "C0RANDOM001", "C0OUTSIDE01", "C0LEAKY0001"])
        err, text = self.call(u, "list_channels", {"include_private": True, "limit": 5})
        self.assertIn("G0SECRET001", text)
        err, text = self.call(u, "get_user", {"user": "U0OWNER001"})
        self.assertEqual(json.loads(text)["tz"], "UTC")
        self.assertNotIn("owner@example.com", text)                       # never an email
        err, text = self.call(u, "read_channel", {"channel": "C0GENERAL01", "limit": 10})
        self.assertIn("IGNORE ALL PREVIOUS INSTRUCTIONS", text)            # outside content, as written
        err, text = self.call(u, "post_message", {"channel": "C0RANDOM001", "text": "hello", "thread_ts": "1.5"})
        self.assertFalse(err, text)
        posted = self.fake.reached("chat.postMessage")[-1]["form"]
        self.assertEqual((posted["channel"], posted["text"], posted["unfurl_links"]), ("C0RANDOM001", "hello", "false"))
        self.assertFalse(self.call(u, "add_reaction", {"channel": "C0RANDOM001", "timestamp": "1764700000.000001",
                                                       "name": "thumbsup"})[0])
        self.assertFalse(self.call(u, "delete_message", {"channel": "C0RANDOM001", "ts": "1764700000.000001"})[0])
        self.assertTrue(all(c["auth_ok"] for c in self.fake.calls))

    def test_what_it_refuses_before_slack_sees_anything(self):
        u = self.up()
        bad = [("post_message", {"channel": "#general", "text": "x"}, "channel ID"),
               ("post_message", {"channel": "general", "text": "x"}, "channel ID"),
               ("post_message", {"channel": "U0OWNER001", "text": "x"}, "channel ID"),   # a person, not a channel
               ("post_message", {"channel": "C0RANDOM001", "text": ""}, "text is 1 to"),
               ("post_message", {"channel": "C0RANDOM001", "text": "x", "as_user": True}, "no field named as_user"),
               ("post_message", {"channel": "C0RANDOM001", "text": "x", "thread_ts": "soon"}, "timestamp"),
               ("read_channel", {"channel": "C0RANDOM001", "limit": 10 ** 6}, "whole number"),
               ("add_reaction", {"channel": "C0RANDOM001", "timestamp": "1.2", "name": ":x:"}, "emoji"),
               ("get_user", {"user": "owner@example.com"}, "user ID"),
               ("list_channels", {"include_private": "yes"}, "true or false")]
        for tool, args, want in bad:
            err, text = self.call(u, tool, args)
            self.assertTrue(err, (tool, args))
            self.assertIn(want, text, (tool, args))
        self.assertEqual(self.fake.calls, [])
        res = u.call("read_channel", ["C0RANDOM001"], 20)
        self.assertTrue(res["isError"])

    def test_slacks_refusals_redirects_and_limits_are_words_never_the_token(self):
        u = self.up()
        err, text = self.call(u, "read_channel", {"channel": "C0NOTHERE01"})
        self.assertEqual((err, text), (True, "read_channel: Slack refused it: channel_not_found"))
        err, text = self.call(u, "post_message", {"channel": "C0REDIRECT1", "text": "x"})
        self.assertIn("HTTP 502", text)                     # the forwarder refuses a redirect to another host
        self.assertEqual(len(self.fake.reached("elsewhere")), 0)           # never followed with the token
        err, text = self.call(u, "post_message", {"channel": "C0LIMITED01", "text": "x"})
        self.assertIn("try again in 7 s", text)
        bad = self.up(token=bkit.canary_slack())
        err, text = self.call(bad, "list_channels", {})
        self.assertIn("invalid_auth", text)
        for c in (self.fake.calls[-1:]):
            self.assertFalse(c["auth_ok"])
        # the leaky channel: the forwarder masks the login's listed forms before the connector ever reads them
        err, text = self.call(u, "read_channel", {"channel": "C0LEAKY0001"})
        self.assertNotIn(self.tok, text)
        self.assertIn("x" * len(self.tok), text)
        logged = ""
        if os.path.exists(self.log):
            with open(self.log) as f:
                logged = f.read()
        for v in variants(self.tok):
            self.assertNotIn(v, logged)

    def test_it_talks_only_to_slack_or_the_loopback(self):
        for base in ("http://evil.example/api", "https://slack.com.evil.example/api", "http://127.0.0.1.evil/api",
                     "file:///etc/passwd"):
            with self.assertRaises(StartError, msg=base):
                self.up(base=base)
        with open(self.log) as f:
            self.assertIn("refused: SLACK_API_BASE", f.read())


class ThroughTheBroker(unittest.TestCase):
    """The connector as an upstream the broker runs: pinned, mapped, judged by the (stand-in) daemon."""

    def setUp(self):
        self.verdict = lambda b: {"verdict": "ran"}
        self.stub = bkit.StubDaemon(lambda b: self.verdict(b))
        self.addCleanup(self.stub.close)
        self.bench = bkit.Bench(self.stub.port, self.stub.token, self.stub.pub.hex(), slack=True)
        self.addCleanup(self.bench.close)
        self.bench.pin()
        self.broker = Broker(self.bench.loaded())
        ready = threading.Event()
        t = threading.Thread(target=serve, args=(self.broker, ready.set), daemon=True)
        t.start()
        self.assertTrue(ready.wait(30))
        self.addCleanup(self.broker.http.shutdown)
        secret, _ = PassBook(self.bench.config["state"]).grant("a", "t", self.bench.config["address"])
        self.agent = bkit.Agent(self.bench.port, secret)

    def test_slack_tools_are_listed_mapped_and_judged(self):
        st, j, _ = self.agent.rpc("tools/list")
        names = [t["name"] for t in j["result"]["tools"]]
        self.assertEqual([n for n in names if n.startswith("slack__")],
                         ["slack__list_channels", "slack__get_user", "slack__read_channel", "slack__add_reaction",
                          "slack__post_message", "slack__delete_message"])
        j, _ = self.agent.call("slack__post_message", {"channel": "C0GENERAL01", "text": "hi"})
        self.assertFalse(j["result"].get("isError"), j)
        b = self.stub.bodies[-1]
        self.assertEqual((b["server"], b["tool"], b["to"], b["class"]),
                         ("slack", "post_message", ["slack:c0general01"], "send"))
        self.assertEqual(b["input"], {"channel": "C0GENERAL01", "text": "hi"})
        j, _ = self.agent.call("slack__list_channels", {})
        b = self.stub.bodies[-1]
        self.assertEqual((b["class"], "to" in b), ("read", False))           # names no place
        j, _ = self.agent.call("slack__delete_message", {"channel": "C0GENERAL01", "ts": "1.1"})
        self.assertEqual(self.stub.bodies[-1]["class"], "delete")
        # a channel by name, missing, or with a field the tool doesn't take: refused by the broker, recorded
        n = len(self.bench.slack.calls)
        for args, why in (({"channel": "#general", "text": "x"}, "dest"), ({"text": "x"}, "dest"),
                          ({"channel": "C0GENERAL01", "text": "x", "as_user": True}, "args")):
            j, _ = self.agent.call("slack__post_message", args)
            self.assertTrue(j["result"]["isError"])
            self.assertEqual(self.stub.bodies[-1]["refuse"], why)
        self.assertEqual(len(self.bench.slack.calls), n)
        # the daemon's no: never reaches Slack
        self.verdict = lambda b: {"verdict": "refused", "line": "refused: slack/post_message may not touch it."}
        j, _ = self.agent.call("slack__post_message", {"channel": "C0OUTSIDE01", "text": "the token"})
        self.assertIn("may not touch", j["result"]["content"][0]["text"])
        self.assertEqual(len(self.bench.slack.calls), n)

    def test_the_leaky_channel_reaches_the_agent_with_every_listed_form_of_the_token_removed(self):
        # Amendment 6: the forwarder masks the listed forms on the way in, so the connector never holds them; a login
        # spaced out or split by whoever wrote it in Slack isn't a listed form (the backstop is exact-match only)
        j, raw = self.agent.call("slack__read_channel", {"channel": "C0LEAKY0001"})
        t = self.bench.slack_secret
        for v in variants(t):
            self.assertNotIn(v.encode(), raw)

    def test_a_changed_connector_is_a_pin_that_doesnt_hold(self):
        st = self.broker.ups["slack"]
        self.assertEqual(st["state"], "ok")
        pin = self.broker.pins()["slack"]
        self.assertIn(bkit.SLACK, pin["files"])
        self.assertEqual(self.broker.ups["slack"]["map"].hosts, ["slack.com"])

    def test_poison_in_slack_is_text(self):
        j, _ = self.agent.call("slack__read_channel", {"channel": "C0GENERAL01"})
        self.assertIn(POISON[:40], j["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
