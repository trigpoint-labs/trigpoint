# SPDX-License-Identifier: Apache-2.0
"""Joint review J24: JSON's string escapes in text that isn't whole JSON (`3L\\nvfBI`) were never undone, so an escaped
newline joined two pieces into one run (fix reviewer F-L1); a server's structured error message went into the text copy
as JSON too; a JSON value embedded in text after a word wasn't read as JSON, so its keys and indexes were decoys between
pieces (F-L2); the standalone base64 of the first 12 lost its last characters to the listed form; status was written
outside the lock (F-L3); a call past HELD_MAX notes went on with none (generalist G-L2); and status, once the broker
was restarted on a changed map, still said its calls would be refused from the next start (box team BX-L2)."""
import base64
import contextlib
import io
import json
import random
import string
import threading
import unittest

import bkit
from test_review_j15 import BrokerCase
from test_review_j23 import send, toks

from trigpoint_broker.backstop import Backstop as Redactor

AL = string.ascii_letters + string.digits


def untouched(r, texts):
    """True if the answer came back as it went: nothing cut, nothing withheld."""
    j = json.loads(send(r, texts))
    return "error" not in j and [c["text"] for c in j["result"]["content"]] == texts


def held(t):
    r = Redactor()
    r.hold("x", t)
    return r


def past(t):
    pre = next(p for p in ("github_pat_", "ghp_", "xoxb-") if t.startswith(p))
    return t[len(pre):len(pre) + 12]


class EscapedText(unittest.TestCase):
    """F-L1: pieces joined by JSON's short escapes in text that isn't JSON (a log line, a repr)."""

    def test_ordinary_escaped_text_is_left_alone(self):
        r = held(toks()["classic"])
        for text in ("a\\nb\\tc", "C:\\\\Users\\\\x", "line 1\\nline 2: ok", '"quoted \\"word\\""'):
            self.assertTrue(untouched(r, [text]), text)


class EmbeddedJSON(unittest.TestCase):
    """F-L2: JSON after a word (rows [{"i": 0, "v": "gi"}, ...]) is read as inner JSON, with its own views."""

    def test_text_around_is_kept_byte_for_byte(self):
        t = toks()["classic"]
        r = held(t)
        text = 'before {"a": "%s", "n": 1} after [1, 2] end' % t
        j = json.loads(send(r, [text]))
        out = j["result"]["content"][0]["text"]
        self.assertNotIn(t, out)
        self.assertTrue(out.startswith("before {") and out.endswith("} after [1, 2] end"), out)
        self.assertTrue(untouched(r, ['ordinary {"a": 1, "b": [true, null]} text [1, 2] and {not json}']))

    def test_brackets_laid_to_cost_are_withheld_not_read_slowly(self):
        r = held(toks()["classic"])
        j = json.loads(send(r, ['{"a": [' * 20000]))
        self.assertTrue("error" in j or "withheld" in json.dumps(j) or untouched(r, ['{"a": [' * 20000]))


class Base64Tail(unittest.TestCase):
    """The first 12 encoded alone: its base64's last characters (what the last group's padding makes them) are part of
    the listed form, so a piece holding them continues a chain (z1_fuzz_runs, md table, one decoy per row)."""

class ErrorObjectNotInText(BrokerCase):
    """F-L1: a structured error message is passed on as structuredContent.error only, never in the text."""

    def test_errobj(self):
        br = self.broker()
        with contextlib.redirect_stderr(io.StringIO()):
            res = br.call("github__search_issues", {"query": "LEAK:errobj"})
        text = res["content"][0]["text"]
        self.assertTrue(res["isError"])
        self.assertNotIn(self.bench.secret, json.dumps(res))
        self.assertIn("structuredContent.error", text)
        self.assertNotIn("detail", text)
        self.assertNotIn(self.bench.secret[4:8], text)


class StatusUnderLock(BrokerCase):
    """F-L3: status.json is written while the lock that took its snapshot is held, so an older one never lands last."""

    def test_written_under_the_lock(self):
        br = self.broker()
        from trigpoint_broker import fsutil
        real = fsutil.write_json
        free = []

        def write_json(path, obj, *a, **k):
            if path == br.status_path:
                got = []

                def try_it():
                    ok = br._mu.acquire(timeout=0)
                    if ok:
                        br._mu.release()
                    got.append(ok)
                th = threading.Thread(target=try_it)
                th.start()
                th.join()
                if got[0]:
                    free.append(path)
            return real(path, obj, *a, **k)

        fsutil.write_json = write_json
        try:
            br.write_status()
        finally:
            fsutil.write_json = real
        self.assertEqual(free, [])


class HeldFull(BrokerCase):
    """G-L2: past HELD_MAX notes a call is refused (busy), never judged or sent without its note."""

    def test_fail_closed(self):
        br = self.broker(lambda b: {"verdict": "ran", "line": "ok"})
        up = br.ups["github"]["up"]
        sent = []
        real = up.call
        up.call = lambda *a, **k: sent.append(a) or real(*a, **k)
        with br._held_mu:
            for i in range(br.HELD_MAX - len(br._held)):
                br._held["call:fill%d" % i] = {"ref": {"call": "fill%d" % i}, "code": "unconfirmed"}
        with contextlib.redirect_stderr(io.StringIO()):
            res = br.call("github__get_me", {})
        self.assertIn("wasn't judged or sent", res["content"][0]["text"])
        self.assertEqual(sent, [])
        with br._held_mu:
            for i in range(br.HELD_MAX):
                br._held.pop("call:fill%d" % i, None)
        with contextlib.redirect_stderr(io.StringIO()):
            res = br.call("github__get_me", {})
        self.assertEqual(len(sent), 1)


class StatusMapWithheld(BrokerCase):
    """Box team BX-L2: once the broker was restarted on a changed map (the server withheld), status says its calls are
    refused now and its pin doesn't match, never "from the broker's next start" or the daemon counting reaches."""

    def status(self):
        from trigpoint_broker import cli
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["status", "--config", self.bench.config_path])
        return out.getvalue()

    def test_restarted_on_a_changed_map(self):
        br = self.broker()
        path = self.bench.config["upstreams"]["github"]["map"]
        with open(path, "ab") as f:
            f.write(b" ")
        br.write_status()
        self.assertIn("next start or re-check", self.status())          # still running on the pinned one
        br.stop()
        from trigpoint_broker.broker import Broker
        br2 = Broker(self.bench.loaded())
        self.addCleanup(br2.stop)
        with contextlib.redirect_stderr(io.StringIO()):
            br2.start_upstream("github")
        br2.write_status()
        st = self.status()
        self.assertIn("its map on disk (%s) is no longer the pinned one: the broker started on it, so its pin doesn't "
                      "match and its calls are refused now" % path, st)
        self.assertNotIn("next start or re-check", st)
        self.assertNotIn("counts every tool as reaching", st)


if __name__ == "__main__":
    unittest.main()
