# SPDX-License-Identifier: Apache-2.0
"""GitHub's own MCP server, built from source at the commit pins/github-mcp-server.json names: the program is the one
recorded there, it starts as the broker's upstream with a canary login and no way out to the network, its tools fit
the shipped map, and the broker pins it. Skipped where the built program isn't there (TPB_GITHUB_BIN, default
scratch/go/out/github-mcp-server-static)."""
import contextlib
import io
import json
import os
import shutil
import unittest

import bkit
from trigpoint_broker import cli
from trigpoint_broker.maps import ToolMap
from trigpoint_broker.backstop import Backstop as Redactor, forms as variants
from trigpoint_broker.upstream import Upstream, file_sha256, tools_sha256

PIN = os.path.join(bkit.ROOT, "pins", "github-mcp-server.json")
BIN = os.path.abspath(os.environ.get("TPB_GITHUB_BIN") or
                      os.path.join(bkit.ROOT, "scratch", "go", "out", "github-mcp-server-static"))


@unittest.skipUnless(os.path.exists(BIN), "GitHub's MCP server isn't built here (%s)" % BIN)
class RealGitHubServer(unittest.TestCase):
    def setUp(self):
        with open(PIN) as f:
            self.pin = json.load(f)
        self.d = bkit.tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        # a fine-grained canary: the server asks GitHub for a classic token's scopes at start, never for this shape;
        # and its proxy is a loopback port nothing listens on, so nothing it tries leaves the machine
        self.tok = bkit.canary_github_fine()
        self.conf = {"command": BIN, "args": ["stdio"], "login": "github", "token_env": "GITHUB_PERSONAL_ACCESS_TOKEN",
                     "map": bkit.MAP, "env": {"HTTPS_PROXY": "http://127.0.0.1:%d" % bkit.free_port()}}

    def test_the_program_is_the_one_pinned_and_fits_the_map(self):
        self.assertEqual(file_sha256(BIN), self.pin["sha256"])
        red = Redactor()
        red.hold("github", self.tok)
        log = os.path.join(self.d, "up.log")
        u = Upstream("github", self.conf, self.tok, red, log, home=self.d)
        self.addCleanup(u.stop)
        u.start()
        self.assertEqual(u.server_info["version"], "vcs-" + self.pin["commit"])
        self.assertEqual(len(u.tools), self.pin["tools_default"])
        self.assertEqual(tools_sha256(u.tools), self.pin["tools_sha256_without_scopes"])
        m = ToolMap.load(bkit.MAP)
        self.assertEqual(m.fit(u.tools), [])
        self.assertEqual([t["name"] for t in u.tools if m.entry(t["name"]) is None], [])
        # the map serves exactly the tools this server serves by default, and hides every other (J3 method change)
        self.assertEqual({t["name"] for t in u.tools}, {n for n, e in m.tools.items() if not m.hidden(n)})
        with open(bkit.FIXTURE) as f:
            fx = {t["name"]: t for t in json.load(f)["tools"]}
        for t in u.tools:
            self.assertEqual(sorted(t["inputSchema"].get("properties") or {}),
                             sorted(fx[t["name"]]["inputSchema"].get("properties") or {}), t["name"])
        u.stop()
        if os.path.exists(log):
            with open(log) as f:
                logged = f.read()
            for v in variants(self.tok):
                self.assertNotIn(v, logged)

    def test_the_broker_pins_it(self):
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        b = bkit.Bench(stub.port, stub.token, stub.pub.hex(), secret=self.tok)
        self.addCleanup(b.close)
        b.config["upstreams"]["github"] = dict(self.conf, map=b.config["upstreams"]["github"]["map"])
        b.write_config()
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main(["pin", "github", "--yes", "--config", b.config_path])
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIn(self.pin["sha256"], out.getvalue())
        with open(os.path.join(b.config["state"], "pins.json")) as f:
            pins = json.load(f)
        self.assertEqual(pins["github"]["binary"], self.pin["sha256"])
        for v in variants(self.tok):
            self.assertNotIn(v, out.getvalue())


if __name__ == "__main__":
    unittest.main()
