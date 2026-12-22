# SPDX-License-Identifier: Apache-2.0
"""Joint review J18: the broker's lows, each with the test that failed before it."""
import ctypes
import json
import os
import platform
import struct
import subprocess
import sys
import time
import unittest

import bkit

from trigpoint_broker import confine
from trigpoint_broker import backstop as redact
from trigpoint_broker.broker import pin_differences
from trigpoint_broker.maps import DestRefused, ToolMap
from trigpoint_broker.backstop import Backstop as Redactor
from trigpoint_broker.upstream import Upstream, tools_sha256

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOKS = {"classic": bkit.canary_github(), "fine": bkit.canary_github_fine(), "slack": bkit.canary_slack()}


class MixedCasePercent(unittest.TestCase):
    """Fix L1: the first 12 characters each %XX-encoded, the hex digits in mixed case, whole or split."""

    def test_mixed_hex_case(self):
        r = Redactor()
        for k, v in TOKS.items():
            r.hold(k, v)
        for kind, tok in TOKS.items():
            pre = next((p for p in redact.PREFIXES if tok.startswith(p)), "")
            part = tok[len(pre):len(pre) + 12]
            for e in ("".join(("%%%02x" if i % 2 else "%%%02X") % b for i, b in enumerate(part.encode())),
                      "".join(("%%%02X" if i % 2 else "%%%02x") % b for i, b in enumerate(part.encode()))):
                for parts in ([e], ["the value is " + e + " ok"], [e[:7], e[7:]], [e[:3], e[3:20], e[20:]]):
                    for ans in ({"content": [{"type": "text", "text": p} for p in parts]},
                                {"content": [], "structuredContent": {"items": parts}}):
                        out, _ = r.scrub_answer(ans)
                        joined = json.dumps(out)
                        self.assertNotIn(e, joined, (kind, parts))
        # and ordinary percent-encoding is left as it is
        out, _ = r.scrub_answer({"content": [{"type": "text", "text": "a%2fb%2Fc%20d"}]})
        self.assertEqual(out["content"][0]["text"], "a%2fb%2Fc%20d")


class PinHoldsItsOwnList(unittest.TestCase):
    """Generalist L3: the list the agent is shown is the pin's own, held to the pin's own hash of it."""

    def test_a_tool_added_by_hand_breaks_the_pin(self):
        tools = [{"name": "a", "inputSchema": {"type": "object"}}]
        obs = {"binary": "b", "files": {}, "map_sha256": "m", "launch_sha256": "l", "launch_keys": ["x"],
               "tools_sha256": tools_sha256(tools), "tools": tools}
        pin = dict(obs)
        self.assertEqual(pin_differences(pin, obs), [])
        pin["tools"] = tools + [{"name": "added_by_hand", "inputSchema": {"type": "object"}}]
        self.assertTrue(any("own tool list's hash" in x for x in pin_differences(pin, obs)))


class TrailingSlash(unittest.TestCase):
    """Generalist L4: a trailing / on a folder is taken where the call is judged at its repo; refused, and said why,
    where it is judged at its path."""

    def test_trailing_slash(self):
        m = ToolMap.load(os.path.join(ROOT, "maps", "github.json"))
        self.assertEqual(m.dests("get_file_contents", {"owner": "acme", "repo": "site", "path": "docs/"}),
                         ["github:acme/site"])
        with self.assertRaises(DestRefused) as c:
            m.dests("get_file_contents", {"owner": "acme", "repo": "site", "path": "docs/../x"})
        with self.assertRaises(DestRefused) as c:
            m.dests("delete_file", {"owner": "acme", "repo": "site", "path": "docs/", "message": "m", "branch": "b"})
        self.assertIn("a trailing /", str(c.exception))


class BadIdOnce(unittest.TestCase):
    """Generalist L5: a server sending ids that aren't strings or numbers is said in the journal once, not per
    message."""

    def test_once(self):
        d = os.path.join(bkit.SCRATCH, "badid18-%d" % time.monotonic_ns())
        os.makedirs(d)
        fake = os.path.join(d, "fake.py")
        with open(fake, "w") as f:
            f.write('''import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("method") == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"serverInfo": {"name": "x", "version": "0"},
                                                                      "capabilities": {}}}), flush=True)
    elif m.get("method") == "tools/list":
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"tools": []}}), flush=True)
    elif m.get("method") == "tools/call":
        for i in range(50):
            print(json.dumps({"jsonrpc": "2.0", "id": [i], "result": {}}), flush=True)
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"content": []}}), flush=True)
''')
        drv = os.path.join(d, "drv.py")
        with open(drv, "w") as f:
            f.write("import sys; sys.path.insert(0, %r)\nfrom trigpoint_broker.upstream import Upstream\n"
                    "u = Upstream('x', {'command': sys.executable, 'args': ['-I', %r]}, None, None, %r, home=%r)\n"
                    "u.start(); u.call('t', {}, timeout=10); u.stop()\n" % (ROOT, fake, os.path.join(d, "x.log"), d))
        r = subprocess.run([sys.executable, "-I", drv], capture_output=True, text=True, timeout=60,
                           env=dict(os.environ))
        self.assertEqual(r.stderr.count("isn't a string or a number"), 1, r.stderr)


class Dnotify(unittest.TestCase):
    """Box BX-L1: the broker's seccomp filter refuses fcntl(F_NOTIFY) and lets every other fcntl through."""

    @unittest.skipUnless(platform.machine() in confine.MACHINES, "no filter for this machine")
    def test_the_filter_refuses_dnotify_only(self):
        probe = ("import ctypes, fcntl, os, platform, struct, sys\nsys.path.insert(0, %r)\n"
                 "from trigpoint_broker import confine\n"
                 "prog = confine.program(platform.machine(), [os.getuid() or 4242], [os.getgid() or 4242])\n"
                 "buf = b''.join(struct.pack('<HBBI', *x) for x in prog)\n"
                 "filt = ctypes.create_string_buffer(buf, len(buf))\n"
                 "fp = struct.pack('<HxxxxxxQ', len(prog), ctypes.addressof(filt))\n"
                 "fb = ctypes.create_string_buffer(fp, len(fp))\nlibc = ctypes.CDLL(None, use_errno=True)\n"
                 "assert libc.prctl(38, 1, 0, 0, 0) == 0\n"
                 "assert libc.syscall(confine.MACHINES[platform.machine()][1]['seccomp'], 1, 0, "
                 "ctypes.c_void_p(ctypes.addressof(fb))) == 0\n"
                 "d = os.open('.', os.O_RDONLY)\nfcntl.fcntl(d, fcntl.F_GETFL)\n"
                 "try:\n    fcntl.fcntl(d, fcntl.F_NOTIFY, fcntl.DN_ACCESS)\n    print('dnotify set')\n"
                 "except OSError as e:\n    print('dnotify refused', e.errno)\n") % ROOT
        r = subprocess.run([sys.executable, "-I", "-c", probe], capture_output=True, text=True, timeout=30,
                           cwd=bkit.SCRATCH)
        self.assertEqual(r.stdout.strip(), "dnotify refused 1", r.stderr)


class Words(unittest.TestCase):
    def test_words(self):
        readme = open(os.path.join(ROOT, "README.md")).read()
        self.assertIn("the hex digits in any case", readme)
        self.assertIn("pin, dest, args, down, login, unknown, busy, checking", readme)
        dep = open(os.path.join(ROOT, "DEPLOY.md")).read()
        self.assertIn("dnotify", dep)
        cli = open(os.path.join(ROOT, "trigpoint_broker", "cli.py")).read()
        self.assertIn("go-github's refusal", cli)


if __name__ == "__main__":
    unittest.main()
