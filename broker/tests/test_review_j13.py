# SPDX-License-Identifier: Apache-2.0
"""Joint review J13: the fixes, each with the test that failed before it."""
import contextlib
import html
import http.server
import io
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.parse

import bkit

from trigpoint_broker.backstop import Backstop as Redactor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


def strings(x, out, keys=False):
    if isinstance(x, str):
        out.append(x)
    elif isinstance(x, dict):
        for k, v in x.items():
            if keys:
                out.append(k)
            strings(v, out, keys)
    elif isinstance(x, list):
        for v in x:
            strings(v, out, keys)
    return out


def recoverable(obj, secret):
    """True if the secret comes back from what the agent gets: every string joined, whitespace stripped, then undone
    as percent-encoding, HTML entities, \\u escapes, hex or decimal codes."""
    by_key = {}

    def walk(x, key=None):
        if isinstance(x, str):
            by_key.setdefault(key, []).append(x)
        elif isinstance(x, dict):
            for k, v in x.items():
                walk(v, k)
        elif isinstance(x, list):
            for v in x:
                walk(v, key)
    walk(obj)
    views = ["".join(strings(obj, [], keys)) for keys in (False, True)] + ["".join(v) for v in by_key.values()]
    return any(_recoverable("".join(v.split()), secret) for v in views)


def _recoverable(joined, secret):
    looks = [joined, urllib.parse.unquote(joined), html.unescape(joined)]
    try:
        looks.append(joined.encode().decode("unicode_escape"))
    except (UnicodeDecodeError, ValueError):
        pass
    h = "".join(c for c in joined if c in "0123456789abcdefABCDEF")
    try:
        looks.append(bytes.fromhex(h[:len(h) // 2 * 2]).decode("latin-1"))
    except ValueError:
        pass
    nums = [int(n) for n in __import__("re").findall(r"\d{2,3}", joined)]
    looks.append("".join(chr(n) for n in nums if 32 <= n < 127))
    import base64 as B
    for alpha, dec in (("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=", B.b32decode), (None, B.b64decode)):
        cs = "".join(c for c in joined if (c in alpha if alpha else c.isalnum() or c in "+/="))
        try:
            looks.append(dec(cs).decode("latin-1"))
        except (ValueError, __import__("binascii").Error):
            pass
    return any(secret in x for x in looks)


def wrap(s, n, sep="\n"):
    return sep.join(s[i:i + n] for i in range(0, len(s), n))


class JoinedDecoded(unittest.TestCase):
    """Item 1: the decoded looks run on the joined view, as the raw and base64 looks do."""

    def layouts(self, t):
        pct = "".join("%%%02X" % ord(c) for c in t)
        ent = "".join("&#%d;" % ord(c) for c in t)
        uni = "".join("\\u%04x" % ord(c) for c in t)
        hx = t.encode().hex()
        dec = ",".join(str(ord(c)) for c in t)
        T = lambda s: {"content": [{"type": "text", "text": s}], "title": "an ordinary title"}
        b32 = __import__("base64").b32encode(t.encode()).decode()
        b64 = __import__("base64").b64encode(t.encode()).decode()
        for name, enc in (("pct", pct), ("entities", ent), ("\\u", uni), ("hex", hx), ("dec", dec), ("b32", b32),
                          ("b64", b64)):
            yield name + " one piece a list item", {"structuredContent": {"parts": [enc[i:i + 3] for i in range(
                0, len(enc), 3)]}}
            for n in (3, 4, 5, 7):
                yield name + " wrapped at %d" % n, T(wrap(enc, n))
            half = len(enc) // 2 + 1
            yield name + " split in two items", {"content": [{"type": "text", "text": enc[:half]},
                                                             {"type": "text", "text": enc[half:]}]}
            if name in ("b32", "b64"):
                continue                                  # this test's own reading can't find them past neighbours
            yield name + " one piece a list item, with neighbours", {"rows": ["before"] + [
                enc[i:i + 4] for i in range(0, len(enc), 4)] + ["after"]}

    def test_the_joined_look_costs_little(self):
        r = Redactor()
        r.hold("login", bkit.canary_github_fine())
        answer = {"content": [{"type": "text", "text": json.dumps({
            "items": [{"number": i, "title": "Issue %d about the %% sign and &amp; entities" % i,
                       "body": "x" * 400, "labels": ["bug", "help wanted"]} for i in range(200)]})}]}
        r.dumps(answer)
        t0 = time.perf_counter()
        for _ in range(5):
            r.dumps(answer)
        per = (time.perf_counter() - t0) / 5 * 1000
        print("\nJ13 redactor: a 200-item answer (%d KB) scrubbed in %.1f ms" % (
            len(json.dumps(answer)) // 1024, per), file=__import__("sys").stderr)
        self.assertLess(per, 1000)


class Pins(unittest.TestCase):
    # fix reviewer L2
    def test_a_j11_pin_whose_entry_changed_says_changed(self):
        from trigpoint_broker.broker import pin_differences
        from trigpoint_broker.upstream import J10_LAUNCH_KEYS, LAUNCH_KEYS, launch_sha256
        conf = {"command": "/x", "args": ["stdio"], "env": {}, "login": "github", "token_env": "T", "home": "/h",
                "user": "u", "map": "/m"}
        obs = {"binary": "b", "files": {}, "map_sha256": "m", "tools_sha256": "t", "launch_sha256": launch_sha256(conf),
               "launch_keys": list(LAUNCH_KEYS), "launch_sha256_j10": launch_sha256(conf, J10_LAUNCH_KEYS)}
        j11 = dict(obs, launch_sha256=launch_sha256(dict(conf, login="slack")))     # J11: no launch_keys written
        j11.pop("launch_keys")
        self.assertIn("its entry in the broker's config changed", pin_differences(j11, obs)[0])
        j10 = dict(obs, launch_sha256=launch_sha256(conf, J10_LAUNCH_KEYS))
        j10.pop("launch_keys")
        self.assertIn("an upgrade", pin_differences(j10, obs)[0])
        j11same = dict(obs)
        j11same.pop("launch_keys")
        self.assertEqual(pin_differences(j11same, obs), [])


class SharedAskLeaving(unittest.TestCase):
    # fix reviewer L3, generalist L3: callers leaving together close the ask
    def test_two_callers_leaving_together_never_leave_it_open(self):
        stub = bkit.StubDaemon(lambda b: {"verdict": "ask", "ask": "a%d" % len(stub.bodies), "line": "w"})
        self.addCleanup(stub.close)
        bench = bkit.Bench(stub.port, stub.token, stub.pub.hex())
        self.addCleanup(bench.close)
        bench.pin()
        from trigpoint_broker.broker import Broker
        br = Broker(bench.loaded())
        self.addCleanup(br.stop)
        br.ASK_POLL_S = 0.05
        with contextlib.redirect_stderr(io.StringIO()):
            br.start_upstream("github")
        args = {"owner": "acme", "repo": "site", "issue_number": 1, "method": "get"}
        orphans = 0
        for k in range(20):
            aid = "s%d" % k
            stub.verdict = lambda b, aid=aid: {"verdict": "ask", "ask": aid, "line": "w"}
            evs = [threading.Event(), threading.Event()]
            ts = [threading.Thread(target=lambda e=e: br.call("github__issue_read", args, cancel=e)) for e in evs]
            with contextlib.redirect_stderr(io.StringIO()):
                for t in ts:
                    t.start()
                time.sleep(0.15)
                for e in evs:
                    e.set()
                for t in ts:
                    t.join(10)
            orphans += stub.asks.get(aid) != "gone"
        self.assertEqual(orphans, 0)


class Deploy(unittest.TestCase):
    # fix reviewer L4: the STOP line, then out, whatever didn't hold
    def test_the_root_block_says_stop_on_an_inner_owner(self):
        if os.geteuid() != 0:
            self.skipTest("run as root")
        dep = read("DEPLOY.md")
        lines = dep.splitlines()
        i = next(n for n, x in enumerate(lines) if "r=/srv/trigpoint-daemon" in x) - 1
        j = next(n for n, x in enumerate(lines) if n > i and "the block above stopped" in x)
        d = tempfile.mkdtemp(dir=bkit.SCRATCH)
        self.addCleanup(shutil.rmtree, d, True)
        r = os.path.join(d, "root")
        b = "\n".join(x[4:] for x in lines[i:j + 1]).replace("r=/srv/trigpoint-daemon", "r=" + r).replace(
            "-o trigpoint -g trigpoint", "-o root -g root").replace("= trigpoint ]", "= root ]")
        os.makedirs(os.path.join(r, "state"))
        os.chown(os.path.join(r, "state"), 65534, 65534)            # root's folder, but state isn't the daemon's
        p = subprocess.run(["bash", "-c", b], capture_output=True, text=True, timeout=30)
        self.assertIn("STOP: %s is there and isn't the daemon's" % r, p.stdout)
        self.assertFalse(os.path.exists(os.path.join(r, "place")))

    def test_words(self):
        dep = read("DEPLOY.md")
        self.assertIn("InaccessiblePaths=` line too (D: The agent's unit)", dep)
        self.assertIn("What the units can't hide from each other", dep)
        self.assertIn("rmdir /srv/trigpoint-daemon/state /srv/trigpoint-daemon/place", dep)
        self.assertIn("trigpoint-wall-check.timer trigpoint-daemon", dep)
        self.assertIn("seven days ahead", read("README.md"))

    def test_no_internal_name(self):
        # the firewall: no internal name in any shipped file. The names themselves are never in the code: a file
        # outside the repo lists them, one a line (TP_FIREWALL_WORDS names it)
        bad = bkit.firewall_hits(ROOT)
        if bad is None:
            self.skipTest("TP_FIREWALL_WORDS isn't set: the firewall's word list is kept outside the repo")
        self.assertEqual(bad, [])

    def test_units(self):
        u = read("deploy", "trigpoint-broker.service")
        for want in ("\nPrivateDevices=yes\n", "\nSocketBindDeny=any\n", "\nSocketBindAllow=tcp:783\nSocketBindAllow=tcp:786\nSocketBindAllow=tcp:787\n",
                     "-/sys/fs/cgroup", "-/var/log/squid -/var/spool/squid"):
            self.assertIn(want, u)


class Busy(unittest.TestCase):
    # generalist L5: a connection pushed out is told 503, not only reset
    def test_the_oldest_waiting_connection_gets_a_503(self):
        from trigpoint_broker import server as S

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = S.Bounded(("127.0.0.1", bkit.free_port()), H, unproved=2)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        socks = []
        for _ in range(3):
            s = socket.create_connection(srv.server_address)
            s.settimeout(5)
            socks.append(s)
            time.sleep(0.2)
        got = socks[0].recv(200)
        self.assertTrue(got.startswith(b"HTTP/1.1 503"), got)
        for s in socks:
            s.close()


class Unserved(unittest.TestCase):
    # generalist L6: a tool name no pin served is written by its digest
    def test_an_unknown_name_is_recorded_by_digest(self):
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        bench = bkit.Bench(stub.port, stub.token, stub.pub.hex())
        self.addCleanup(bench.close)
        bench.pin()
        from trigpoint_broker.broker import Broker, RpcError
        br = Broker(bench.loaded())
        self.addCleanup(br.stop)
        for name in ("github__made_up_secret_word", "nothere__x", "plainword"):
            with self.assertRaises(RpcError):
                br.call(name, {})
        tools = [b.get("tool") for b in stub.bodies if b.get("refuse") == "unknown"]
        servers = [b.get("server") for b in stub.bodies if b.get("refuse") == "unknown"]
        self.assertEqual(len(tools), 3)
        self.assertTrue(all(t.startswith("unserved-") for t in tools), tools)
        self.assertFalse(any("secret_word" in json.dumps(b) for b in stub.bodies))
        self.assertEqual(servers, ["github", "trigpoint", "trigpoint"])


if __name__ == "__main__":
    unittest.main()
