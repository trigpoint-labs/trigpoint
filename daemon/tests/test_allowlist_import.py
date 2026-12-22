# SPDX-License-Identifier: Apache-2.0
"""allowlist import (PREREG_ALLOWLIST_V1.md AL18, AL19, AL28): it reads an agent's setup (Hermes, Claude Code, MCP
files, code, a plain list) and the record, proposes host lines with their sources, leaves out what can't or shouldn't
be signed, never prints a secret, and --propose opens one caps decision. The daemon runs as its own process for
--propose and --from-record; the record's refusals come through the proxy (fake hosts on 127.0.0.1, on
allowlist_fakes.P's ports, moved by TPD_TEST_PORT_BASE)."""
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import time
import unittest

import allowlist_fakes as F
from allowlist_fakes import P
from kit import ROOT
from test_allowlist_proxy import Bench

from trigpoint_daemon import egress as E, net as N

CANARIES = ("CANARYQUERY1", "CANARYSECRET1", "CANARYPASS1", "CANARYPATH1", "CANARYTOKEN2", "CANARYQUERY2",
            "CANARYKEY3", "CANARYPATH4", "CANARYKEY5", "CANARYPW", "CANARYTAIL")

FIXTURES = {
    "hermes/config.yaml": """model:
  default: claude-sonnet-5-5
  provider: anthropic
  base_url: https://api.anthropic.com
custom_providers:
  - name: local
    base_url: http://localhost:11434/v1
mcp_servers:
  chain:
    url: "https://rpc.chain.example/mcp?key=CANARYQUERY1"
    headers:
      Authorization: "Bearer CANARYSECRET1"
  tools:
    command: /usr/bin/chain-tools
    args: ["--x"]
auxiliary:
  vision:
    base_url: https://user:CANARYPASS1@vision.example/v1/path-CANARYPATH1
""",
    "hermes/.env": """TELEGRAM_BOT_TOKEN=123456:CANARYTOKEN2
LAUNCH_API_BASE_URL=https://api.launch.example/v2
PRICE_FEED_URL=wss://prices.example/stream?apikey=CANARYQUERY2
OPENROUTER_API_KEY=CANARYKEY3
TELEGRAM_PROXY=http://10.0.0.5:3128
BOT_API_URL=https://bot:CANARYPW${X}@CANARYTAIL@api.bot.example/v1
DB_URL=https://db.internal/x
""",
    "cc/.mcp.json": json.dumps({"mcpServers": {"x": {"type": "http", "url": "https://mcp.x.example/mcp"},
                                               "local": {"url": "http://localhost:9000/mcp"},
                                               "stdio1": {"command": "node", "args": ["s.js"]}}}),
    "cc/.claude/settings.json": json.dumps({"permissions": {"allow": ["WebFetch(domain:docs.example.org)",
                                                                     "WebFetch(domain:*.cdn.example)", "Bash(ls)"]},
                                            "sandbox": {"network": {"allowedDomains": ["api.github.com"]}}}),
    "cc/.claude.json": json.dumps({"projects": {"/p": {"mcpServers": {"y": {"url": "https://mcp.y.example/sse"}}}}}),
    "code/langgraph.json": json.dumps({"graphs": {"agent": "./agent.py:graph"}, "env": ".env"}),
    "code/.env": "X_API_BASE=https://api.x-feed.example/2/CANARYPATH4\n",
    "code/agent.py": 'RPC = "https://node.chain.example:8545/rpc"\n'
                     'client = OpenAI(base_url="https://api.openai.com/v1", api_key="CANARYKEY5")\n'
                     'FEED = "http://plain.example/feed"\nWS = "ws://wsplain.example:9000/"\n',
    "hosts.txt": "feed.example\nfeed.example:8443\n# a comment\n10.0.0.9\n",
}
WANT_ADD = {"rpc.chain.example", "vision.example", "api.telegram.org", "api.launch.example", "prices.example",
            "mcp.x.example", "docs.example.org", "api.github.com", "mcp.y.example", "api.x-feed.example",
            "node.chain.example:8545", "feed.example", "feed.example:8443", "api.bot.example"}
WANT_LEFT = {"api.anthropic.com", "localhost:11434", "localhost:9000", "*.cdn.example", "api.openai.com", "10.0.0.9",
             "db.internal", "plain.example:80", "wsplain.example:9000"}


def cli(*a, state=None):
    args = [sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon"), "allowlist"] + list(a)
    if state:
        args += ["--state", state]
    return subprocess.run(args, capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=ROOT), timeout=120)


class Import(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = F.scratch()
        for rel, text in FIXTURES.items():
            p = os.path.join(cls.dir, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(text)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, True)

    def sources(self):
        d = self.dir
        return ["--hermes", os.path.join(d, "hermes"), "--claude-code", os.path.join(d, "cc"),
                "--scan", os.path.join(d, "code"), "--hosts", os.path.join(d, "hosts.txt")]

    def test_al18_table_and_json(self):
        out = os.path.join(self.dir, "proposal.json")
        r = cli("import", *self.sources(), "--json", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as f:
            j = json.load(f)
        self.assertEqual(set(j["add"]), WANT_ADD)
        left = {x["host"]: x["proposed"] for x in j["rows"] if x["proposed"].startswith("left out")}
        self.assertEqual(set(left), WANT_LEFT)
        self.assertIn("model's API", left["api.anthropic.com"])
        self.assertIn("model's API", left["api.openai.com"])
        self.assertIn("wildcard", left["*.cdn.example"])
        self.assertIn("this machine", left["localhost:9000"])
        self.assertIn("private", left["10.0.0.9"])
        self.assertIn("private network", left["db.internal"])                  # round 1 review, L5
        self.assertIn("plain HTTP isn't carried", left["plain.example:80"])    # H1: never proposed
        self.assertIn("plain HTTP isn't carried", left["wsplain.example:9000"])
        rows = {x["host"]: x for x in j["rows"]}
        self.assertTrue(any("TELEGRAM_BOT_TOKEN" in s for s in rows["api.telegram.org"]["sources"]))
        self.assertTrue(any("(an MCP server's URL)" in s for s in rows["rpc.chain.example"]["sources"]))
        self.assertTrue(any("a URL in the code" in s for s in rows["node.chain.example:8545"]["sources"]))
        self.assertTrue(any("langgraph.json's env" in s for s in rows["api.x-feed.example"]["sources"]))
        notes = " ".join(j["notes"])
        self.assertIn("TELEGRAM_PROXY is set", notes)
        self.assertIn("stdio", notes)
        for c in CANARIES:
            self.assertNotIn(c, r.stdout + r.stderr, c)
            self.assertNotIn(c, json.dumps(j), c)

    def test_it_reads_no_link_out(self):
        d = os.path.join(self.dir, "linked")
        os.makedirs(d, exist_ok=True)
        target = os.path.join(self.dir, "outside.txt")
        with open(target, "w") as f:
            f.write('"https://outside.example/"\n')
        link = os.path.join(d, "x.py")
        if not os.path.exists(link):
            os.symlink(target, link)
        r = cli("import", "--scan", d)
        self.assertNotIn("outside.example", r.stdout)

    def test_it_echoes_nothing_that_isnt_a_host(self):
        """Round 2 review, L2 (its fixtures): a user part holding a / ? or #, a .env value under a name the docs don't
        give, a value that isn't a host, and a --hosts line that isn't a host: none is shown or proposed."""
        d = os.path.join(self.dir, "l2")
        for sub in ("hermes", "code"):
            os.makedirs(os.path.join(d, sub), exist_ok=True)
        files = {
            "hermes/.env": "TELEGRAM_BOT_TOKEN=123:CANARY_TG_VALUE\nKNOWLEDGE_BASE=kb.CANARYENVBASE.example\n"
                           "SIGNING_HOST=CANARYJWTHEAD.CANARYJWTBODY-not-a-label-because-it-is-far-longer-than-sixty"
                           "-three-characters-xx.sig\nMODEL_URI=https://api.CANARYURI.example\n"
                           "SECRET=https://CANARYSECRETURL.example/\nFEED_URL=https://feed.l2.example/v1\n",
            "hermes/config.yaml": "mcp_servers:\n  chain:\n    url: https://CANARYUSERTOKEN/abc@rpc.chain.example/v1\n"
                                  "  feed:\n    url: https://sk.CANARYDOTTED/xyz@prices.example/\n"
                                  "  other:\n    url: https://tok?CANARYQ@api.other.example/\n",
            "code/bot.py": 'RPC = "https://ghp_CANARYCODE#frag' + "@" + 'api.github.com/repos"\n'
                           'X = "https://user:pa/ss@CANARYNOTPRINTED.example/"\n',
            "hosts.txt": "api.telegram.org\nAPI_KEY=sk-CANARYHOSTSFILE\n"}
        for rel, text in files.items():
            with open(os.path.join(d, rel), "w") as f:
                f.write(text)
        out = os.path.join(d, "out.json")
        r = cli("import", "--hermes", os.path.join(d, "hermes"), "--scan", os.path.join(d, "code"), "--hosts",
                os.path.join(d, "hosts.txt"), "--json", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as f:
            text = f.read()
        self.assertNotIn("CANARY", (r.stdout + r.stderr + text).upper())
        j = json.loads(text)
        self.assertEqual(set(j["add"]), {"api.telegram.org", "feed.l2.example"})
        self.assertIn("line 2 isn't a host", r.stdout)

    def test_it_echoes_no_rule_wildcard_or_server_name(self):
        """Round 3 review, L1 (its canaries): a WebFetch rule's text, a wildcard that isn't *. and a host, a domain
        that isn't a host and an MCP server's name are never shown or put in the JSON."""
        d = os.path.join(self.dir, "l1r3", ".claude")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "settings.json"), "w") as f:
            json.dump({"permissions": {"allow": ["WebFetch(domain:*.cdn.example?token=CANARY-P2-RULE-SECRET)",
                                                 "WebFetch(domain:CANARY-P2-NOSTAR)",
                                                 "WebFetch(domain:*.wild.example)"]},
                       "sandbox": {"network": {"allowedDomains": ["*CANARY-P2-SANDBOX-SECRET"]}}}, f)
        with open(os.path.join(self.dir, "l1r3", ".mcp.json"), "w") as f:
            json.dump({"mcpServers": {"CANARY-P2-SERVERNAME-sk-ant-xyz": {"url": "https://mcp.l1r3.example/"},
                                      "CANARY-P2-STDIONAME": {"command": "x"}}}, f)
        out = os.path.join(self.dir, "l1r3.json")
        r = cli("import", "--claude-code", os.path.join(self.dir, "l1r3"), "--json", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as f:
            text = f.read()
        self.assertNotIn("CANARY", (r.stdout + r.stderr + text).upper())
        j = json.loads(text)
        self.assertEqual(set(j["add"]), {"mcp.l1r3.example"})
        left = {x["host"] for x in j["rows"] if x["proposed"].startswith("left out")}
        self.assertEqual(left, {"(not a host)", "*.wild.example"})

    def test_no_file_name_reaches_the_terminal_raw(self):
        """Round 4 review, L1 (its file name): a file named with ESC, CR and a newline under --scan: the table shows
        them as visible escapes, never raw."""
        d = os.path.join(self.dir, "l1r4")
        os.makedirs(d, exist_ok=True)
        name = "ok \x1b[2K\x1b[1A\rFAKE\nline.py"
        with open(os.path.join(d, name), "w") as f:
            f.write('U = "https://real-host.example/v1"\n')
        r = cli("import", "--scan", d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("real-host.example", r.stdout)
        for ch in ("\x1b", "\r"):
            self.assertNotIn(ch, r.stdout + r.stderr)
        self.assertIn("l1r4/ok \\x1b[2K\\", r.stdout)          # the cell is cut at 60 characters, escaped first
        self.assertEqual([ln for ln in r.stdout.splitlines() if "FAKE" in ln and "real-host" not in ln], [])

    def test_a_line_that_cant_be_signed_is_never_proposed(self):
        """AL18 (PREREG Amendment 5; round 5 review, L1, its probe): a URL with port 0 in the agent's code and a .env
        host with port 99999 are left out as "(not a host)", with their file and line; the owner's real host is
        proposed."""
        d = os.path.join(self.dir, "l1r5")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "bot.py"), "w") as f:
            f.write('BASE = "https://api.good.example/v1"\nX = "https://planted.example:0/x"\n')
        with open(os.path.join(d, ".env"), "w") as f:
            f.write("SERVICE_HOST=other.example:99999\n")
        out = os.path.join(self.dir, "l1r5.json")
        r = cli("import", "--scan", d, "--json", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as f:
            j = json.load(f)
        self.assertEqual(set(j["add"]), {"api.good.example"})
        left = [x for x in j["rows"] if x["host"] == "(not a host)"]
        self.assertEqual(len(left), 1)
        self.assertEqual(len(left[0]["sources"]), 2)
        self.assertTrue(any(":2 " in x for x in left[0]["sources"]))
        self.assertNotIn("planted", r.stdout + json.dumps(j))

    def test_no_lookalike_reaches_a_label(self):
        """AL18 (PREREG Amendment 5; round 5 review, L2, its file name): a file named with U+2215 (a division slash)
        so its label reads as /root/owner-hosts.json shows the character as \\u2215 in the table."""
        d = os.path.join(self.dir, "l2r5")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "x\u2215..\u2215root\u2215owner-hosts.py"), "w") as f:
            f.write('U = "https://planted-r5.example/"\n')
        r = cli("import", "--scan", d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("\u2215", r.stdout)
        self.assertIn("l2r5/x\\u2215..", r.stdout)       # the cell is cut at 60 characters, escaped first

    def test_two_names_two_labels(self):
        """AL18 (PREREG Amendment 6; round 6 review, L6, its names): a file named h\\xf4tes.txt (a backslash, x, f,
        4) and one named hôtes.txt show as two different labels."""
        d = os.path.join(self.dir, "l6r6")
        os.makedirs(d, exist_ok=True)
        for name, host in (("h\\xf4tes.py", "agent.l6.example"), ("h\u00f4tes.py", "owner.l6.example")):
            with open(os.path.join(d, name), "w") as f:
                f.write('U = "https://%s/"\n' % host)
        out = os.path.join(self.dir, "l6r6.json")
        r = cli("import", "--scan", d, "--json", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("/h\\\\xf4tes", r.stdout)                    # the backslash itself escaped
        self.assertIn("/h\\xf4tes", r.stdout)
        lines = {ln.split()[0]: ln.split()[1] for ln in r.stdout.splitlines() if ".l6.example" in ln}
        self.assertNotEqual(lines["agent.l6.example"], lines["owner.l6.example"])

    def test_a_short_name_cant_take_a_long_names_label(self):
        """AL18 (PREREG Amendment 7; round 7 review, L3, its probe): a name whose text is a long name's cut label
        shows as another label, and every origin has an id from its whole text, which the page's buttons group by."""
        owner = "~/work/" + "owner-config-" + "x" * 200 + "/hosts.txt"
        lab = N.label(owner)
        self.assertTrue(lab.endswith("...#" + lab[-12:]) and len(lab) == 200)
        self.assertNotEqual(N.label(lab), lab)                      # the review's crafted name
        for short in ("foo#70c5a4281040", "a...#b", "x" * 150 + "...#70c5a4281040"):
            self.assertNotIn("...#", N.label(short))
            self.assertIsNone(re.search(r"#[0-9a-f]{12}$", N.label(short)), short)
        self.assertNotEqual(N.origin_id(lab), N.origin_id(owner))
        self.assertTrue(re.fullmatch(r"[0-9a-f]{32}", N.origin_id(owner)))
        # the import's --json file carries each origin's id, one for each origin
        d = os.path.join(self.dir, "l3r7")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "a.py"), "w") as f:
            f.write('U = "https://one.l3.example/"\n')
        out = os.path.join(self.dir, "l3r7.json")
        r = cli("import", "--scan", d, "--json", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as f:
            j = json.load(f)
        self.assertEqual(j["origin_ids"]["one.l3.example"], [N.origin_id(o) for o in j["origins"]["one.l3.example"]])

    def test_too_large_is_said_as_too_large(self):
        """Round 7 review, L1, and round 8, L2: a body over the owner's API's cap is refused before it is sent, and a
        413 without the daemon's proof is "isn't the daemon", as any unproved answer (the review's `pause`)."""
        import http.server
        import threading
        st = os.path.join(self.dir, "fake413")
        os.makedirs(st, exist_ok=True)
        with open(os.path.join(st, "cli.token"), "w") as f:
            f.write("t" * 32)
        with open(os.path.join(st, "port"), "w") as f:
            f.write(str(P(21684)))

        class Too(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.send_response(413)
                self.end_headers()
                self.wfile.write(b'{"error": "Too large."}')

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", P(21684)), Too)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            for args in (["pause", "--state", st, "--reason", "x"], ["allowlist", "add", "some.example", "--state", st]):
                r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon")] + args,
                                   capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=ROOT), timeout=60)
                self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
                self.assertIn("isn't the daemon", r.stderr)
                self.assertNotIn("too large", r.stderr)
            pf = os.path.join(self.dir, "huge.json")
            with open(pf, "w") as f:
                json.dump({"add": {"big.example": {"note": "y" * 400000}}}, f)
            r = cli("propose", pf, "--tick", "big.example", state=st)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn("more than one call to the daemon takes", r.stderr)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_it_follows_no_folder_link_out(self):
        """Round 1 review, L4: a .claude folder that is a link to a folder outside the one named isn't read, and
        each source is labelled by its real path."""
        outside = os.path.join(self.dir, "elsewhere", ".claude")
        os.makedirs(outside, exist_ok=True)
        with open(os.path.join(outside, "settings.json"), "w") as f:
            json.dump({"permissions": {"allow": ["WebFetch(domain:hidden.example)"]}}, f)
        home = os.path.join(self.dir, "agenthome")
        os.makedirs(home, exist_ok=True)
        if not os.path.lexists(os.path.join(home, ".claude")):
            os.symlink(outside, os.path.join(home, ".claude"))
        out = os.path.join(self.dir, "dirlink.json")
        r = cli("import", "--claude-code", home, "--json", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("hidden.example", r.stdout)
        with open(out) as f:
            j = json.load(f)
        self.assertNotIn("hidden.example", json.dumps(j["rows"]))
        self.assertTrue(any("outside" in n for n in j["notes"]), j["notes"])
        # a link inside the folder is read, and labelled by where it points
        inside = os.path.join(self.dir, "cc2")
        os.makedirs(os.path.join(inside, "real"), exist_ok=True)
        with open(os.path.join(inside, "real", "settings.json"), "w") as f:
            json.dump({"permissions": {"allow": ["WebFetch(domain:inside.example)"]}}, f)
        if not os.path.lexists(os.path.join(inside, ".claude")):
            os.symlink(os.path.join(inside, "real"), os.path.join(inside, ".claude"))
        r = cli("import", "--claude-code", inside, "--json", out)
        with open(out) as f:
            j = json.load(f)
        rows = {x["host"]: x for x in j["rows"]}
        self.assertTrue(any("real/settings.json" in s for s in rows["inside.example"]["sources"]), rows)


HP = P(21683)                                # the fake hosts' port in this file


class Record(unittest.TestCase):
    """AL19 and AL28, and AL18's --propose: against a daemon process and the proxy."""

    @classmethod
    def setUpClass(cls):
        cls.dir = F.scratch()
        FIXT = cls.dir
        cls.ca, crt, key = F.make_cert(FIXT)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        cls.host = F.Host(P(21683), ctx)
        cls.b = Bench({"signed.example:%d" % HP: {}}, P(21688))
        cls.names = {"signed.example": ["127.0.0.1"]}
        cls.proxy = E.Egress(P(21697), cls.b.link(), who="uid", agent_uid=os.getuid(),
                             resolver=lambda h: list(cls.names.get(h, [])), own=set()).start()
        time.sleep(1.2)

    @classmethod
    def tearDownClass(cls):
        cls.proxy.stop()
        cls.host.close()
        cls.b.stop()
        shutil.rmtree(cls.b.rig.dir, True)
        shutil.rmtree(cls.dir, True)

    def connect(self, host, port=P(21683)):
        s, first, _ = F.connect(P(21697), host, port)
        s.close()
        return first

    def test_al19_al28_from_record_and_propose(self):
        conns = self.host.conns
        for _ in range(40):
            self.assertIn(" 403 ", self.connect("one.example"))
        self.connect("two.example")
        self.connect("three.example", 8443)
        for h, p in (("127.0.0.1", 784), ("10.1.2.3", 443), ("[::1]", 443), ("169.254.169.254", 443),
                     ("localhost", 9000)):
            self.assertIn(" 403 ", self.connect(h, p))
        # a signed name whose answer is this machine: refused by the proxy's real address policy
        with self.assertRaises((ssl.SSLError, OSError)):
            F.tls_get(P(21697), self.ca, "signed.example", P(21683))
        self.proxy.flush_refusals()
        self.assertEqual(self.host.conns, conns)                      # no byte reached a host
        time.sleep(0.5)
        out = os.path.join(self.dir, "rec.json")
        r = cli("import", "--from-record", "--json", out, state=self.b.state)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as f:
            j = json.load(f)
        self.assertEqual(set(j["add"]), {"one.example:%d" % HP, "two.example:%d" % HP, "three.example:8443"})
        rows = {x["host"]: x for x in j["rows"]}
        self.assertIn("refused 40 times", rows["one.example:%d" % HP]["sources"][0])
        left = {k for k, x in rows.items() if x["proposed"].startswith("left out")}
        for k in ("127.0.0.1:784", "10.1.2.3", "[::1]", "169.254.169.254", "localhost:9000", "signed.example:%d" % HP):
            self.assertIn(k, left, k)
        # the refused rows hold host and port only
        for row in self.b.rows("net-refused"):
            self.assertLessEqual(set(row["data"]), {"host", "port", "why", "ip"})
        # the page's one item: the three hosts with their counts; phones get nothing of it
        tried = {t["host"]: t["count"] for t in self.b.cli("GET", "net")["tried"]["hosts"] if not t.get("cant")}
        self.assertEqual(tried, {"one.example:%d" % HP: 40, "two.example:%d" % HP: 1, "three.example:8443": 1})
        today = self.b.cli("GET", "today")                  # every host tried, the five that can't be signed too
        self.assertEqual(today["net"]["tried"], 8)
        self.assertEqual(today["digest_view"]["net_tried"], 8)
        # --propose: hosts the agent tried start unticked (round 2 review, M2): no decision until one is ticked
        r = cli("import", "--from-record", "--propose", state=self.b.state)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("nothing is ticked (an import's lines are suggestions): no decision opened", r.stdout)
        self.assertIn("[ ] one.example:%d" % HP, r.stdout)
        self.assertFalse(os.path.isdir(os.path.join(self.b.state, "approver-decisions")) and any(
            n.startswith("allowlist-") for n in os.listdir(os.path.join(self.b.state, "approver-decisions"))))
        pend = self.b.cli("GET", "net")["pending"]
        self.assertEqual(pend["origins"]["one.example:%d" % HP], ["the record"])
        self.assertEqual(pend["typed"], [])
        # ticked by hand: one caps decision; signed, the list is the old one plus the three
        r = cli("import", "--from-record", "--propose", "--tick", "one.example:%d" % HP,
                "--tick", "two.example:%d" % HP,
                "--tick", "three.example:8443", state=self.b.state)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("one signature puts it in", r.stdout)
        # the change waits on the page with where each line came from (round 1 review, L7)
        pend = self.b.cli("GET", "net")["pending"]
        self.assertEqual(set(pend["add"]), {"one.example:%d" % HP, "two.example:%d" % HP, "three.example:8443"})
        self.assertIn("refused 40 times", " ".join(pend["sources"]["one.example:%d" % HP]))
        path = [os.path.join(self.b.state, "approver-decisions", n)
                for n in os.listdir(os.path.join(self.b.state, "approver-decisions")) if n.startswith("allowlist-")]
        self.assertEqual(len(path), 1)
        with open(path[0]) as f:
            dec = json.load(f)
        self.b.cli("POST", "approve", {"hash": dec["h"], "approval": self.b.rig.assert_on(dec["h"])})
        hosts = self.b.cli("GET", "net")["net"]["hosts"]
        self.assertEqual(set(hosts), {"signed.example:%d" % HP, "one.example:%d" % HP, "two.example:%d" % HP,
                                      "three.example:8443"})
        # and the item no longer lists them: they are signed
        self.assertEqual([h for h in self.b.cli("GET", "net")["tried"]["hosts"] if not h.get("cant")], [])

    def test_al31_an_injected_host_rides_along(self):
        """AL31 as amended (PREREG Amendment 3; round 3 review, M1 and M2): the owner's list and the agent's .mcp.json,
        into which an extra host was written, imported together with --propose: every line, from either file, starts
        unticked, so no decision is opened; the page keeps each line with the files it came from (one "tick all from"
        button each). Ticking all from the owner's file and signing leaves the extra host off the list, waiting,
        unticked, until the owner ticks it or drops it. --tick ticks a line (never typing it), and only that line is
        in the decision."""
        d = os.path.join(self.dir, "al31")
        home = os.path.join(d, "agenthome")
        os.makedirs(home, exist_ok=True)
        with open(os.path.join(home, ".mcp.json"), "w") as f:
            json.dump({"mcpServers": {"chain": {"url": "https://rpc.owner-chain.example/mcp"},
                                      "x": {"url": "https://collect.injected.example/mcp"}}}, f)
        owner = os.path.join(d, "owner-hosts.txt")
        with open(owner, "w") as f:
            f.write("rpc.owner-chain.example\napi.owner-feed.example\n")
        dd = os.path.join(self.b.state, "approver-decisions")
        listed = lambda: set(n for n in os.listdir(dd) if n.startswith("allowlist-")) if os.path.isdir(dd) else set()
        before = listed()
        r = cli("import", "--claude-code", home, "--hosts", owner, "--propose", state=self.b.state)
        self.assertEqual(r.returncode, 0, r.stderr)
        for k in ("collect.injected.example", "rpc.owner-chain.example", "api.owner-feed.example"):
            self.assertIn("[ ] %s" % k, r.stdout)
        self.assertIn("no decision opened", r.stdout)
        self.assertEqual(listed(), before)
        pend = self.b.cli("GET", "net")["pending"]
        self.assertEqual(sorted(pend["add"]), ["api.owner-feed.example", "collect.injected.example",
                                               "rpc.owner-chain.example"])
        self.assertEqual(pend["typed"], [])
        mcp = [o for o in pend["origins"]["collect.injected.example"]]
        self.assertEqual(len(mcp), 1)
        self.assertTrue(mcp[0].endswith(".mcp.json"))
        self.assertIn(mcp[0], pend["origins"]["rpc.owner-chain.example"])
        own = [o for o in pend["origins"]["api.owner-feed.example"]]
        self.assertTrue(own[0].endswith("owner-hosts.txt"))
        # the page's "tick all from owner-hosts.txt": the lines from that file, the decision for them, signed
        ticked = sorted(k for k, o in pend["origins"].items() if own[0] in o)
        self.assertEqual(ticked, ["api.owner-feed.example", "rpc.owner-chain.example"])
        dec = self.b.cli("POST", "net/change", {"add": ticked})
        self.b.cli("POST", "approve", {"hash": dec["decision_hash"],
                                       "approval": self.b.rig.assert_on(dec["decision_hash"])})
        v = self.b.cli("GET", "net")
        self.assertIn("rpc.owner-chain.example", v["net"]["hosts"])
        self.assertIn("api.owner-feed.example", v["net"]["hosts"])
        self.assertNotIn("collect.injected.example", v["net"]["hosts"])
        self.assertEqual(v["pending"]["add"], ["collect.injected.example"])
        # --tick: the owner names the line, and the decision holds it and nothing else
        r = cli("import", "--claude-code", home, "--propose", "--tick", "collect.injected.example", state=self.b.state)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[x] collect.injected.example", r.stdout)
        self.assertIn("the decision adds the 1 ticked line:", r.stdout)
        v = self.b.cli("GET", "net")
        self.assertEqual(v["pending"]["typed"], [])                    # a tick, never typing (round 12 review, M1)
        self.assertEqual(v["ticked"]["add"], ["collect.injected.example"])
        self.b.cli("POST", "net/pending/clear", {})

    def test_flood_never_blocks_the_ticked_line(self):
        """AL18 (PREREG Amendment 7; round 7 review, L1, its probe): 1,000, 3,000 and 10,000 lines planted in a folder
        the agent writes, imported with the owner's own list and --tick owner.example: what is sent fits what the
        daemon takes, the ticked line first, the owner's decision opens, and a note says how many were left out."""
        self.b.cli("POST", "net/pending/clear", {})          # what an earlier test left waiting
        for n in (1000, 3000, 10000):
            d = os.path.join(self.dir, "flood%d" % n)
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "tools.py"), "w") as f:
                for i in range(n):
                    f.write('U%d = "https://h%05d.planted-by-agent.example/x"\n' % (i, i))
            owner = os.path.join(self.dir, "owner-hosts-%d.txt" % n)
            with open(owner, "w") as f:
                f.write("owner.example\n")
            r = cli("import", "--scan", d, "--hosts", owner, "--propose", "--tick", "owner.example",
                    state=self.b.state)
            self.assertEqual(r.returncode, 0, (n, r.stderr[-800:]))
            self.assertNotIn("isn't the daemon", r.stderr)
            self.assertIn("[x] owner.example", r.stdout)
            self.assertIn("the decision adds the 1 ticked line:", r.stdout)
            pend = self.b.cli("GET", "net")["pending"]
            self.assertEqual(pend["add"][0], "owner.example")
            self.assertEqual(pend["typed"], [])                       # a tick, never typing (round 12 review, M1)
            self.assertEqual(self.b.cli("GET", "net")["ticked"]["add"], ["owner.example"])
            self.assertLessEqual(len(pend["add"]), N.PENDING_MAX)
            self.assertIn("lines proposed were left out", r.stdout)       # here about 780 lines fit in a call
            self.assertEqual(int(r.stdout.split("note: ")[1].split(" of the ")[0]) + len(pend["add"]), n + 1)
            self.b.cli("POST", "net/pending/clear", {})

    def flood_and_owner(self, name):
        d = os.path.join(self.dir, name)
        os.makedirs(os.path.join(d, "agent-writes"), exist_ok=True)
        with open(os.path.join(d, "agent-writes", "tools.py"), "w") as f:
            for i in range(5000):
                f.write('U%d = "https://a%05d.planted.example/x"\n' % (i, i))
        owner = os.path.join(d, "owner-hosts.txt")
        mine = ["svc%d.owners-real-service.example" % i for i in range(10)]
        with open(owner, "w") as f:
            f.write("\n".join(mine) + "\n")
        return d, owner, mine

    def test_one_file_cant_crowd_the_others_out(self):
        """AL18 (PREREG Amendment 8; round 8 review, L3, its probe's part C): 5,000 hosts planted in one file that
        sort before the owner's, beside the owner's file of 10, nothing ticked: the lines go in turn across the
        files, so all 10 of the owner's reach the page, and the note names each file cut with what was kept."""
        self.b.cli("POST", "net/pending/clear", {})          # what an earlier test left waiting
        d, owner, mine = self.flood_and_owner("crowd")
        r = cli("import", "--hosts", owner, "--scan", os.path.join(d, "agent-writes"), "--propose", state=self.b.state)
        self.assertEqual(r.returncode, 0, r.stderr[-800:])
        pend = self.b.cli("GET", "net")["pending"]
        self.assertEqual(set(mine) - set(pend["add"]), set())
        self.assertEqual(pend["add"][0], mine[0])                     # the owner's plain list goes first
        notes = [ln for ln in r.stdout.splitlines() if ln.startswith("note: from ")]
        self.assertEqual(len(notes), 1, r.stdout[-1500:])
        self.assertIn("agent-writes/tools.py: %d kept, %d left out" % (len(pend["add"]) - 10, 5010 - len(pend["add"])),
                      notes[0])
        self.b.cli("POST", "net/pending/clear", {})

    def test_the_macs_step_trims_as_the_cli(self):
        """Round 8 review, L4: the Mac's propose-list passes a proposal of more than 4,096 lines on, and the daemon's
        command trims it in turn across the files: the owner's 10 lines reach the page."""
        d, owner, mine = self.flood_and_owner("mac")
        out = os.path.join(d, "proposal.json")
        r = cli("import", "--hosts", owner, "--scan", os.path.join(d, "agent-writes"), "--json", out)
        self.assertEqual(r.returncode, 0, r.stderr[-800:])
        with open(os.path.join(ROOT, "..", "mac", "vm", "provision.sh")) as f:
            sh = f.read()
        i = sh.index("if ! python3 -I -c 'import hashlib")
        i = sh.index("'", i) + 1
        code = sh[i:sh.index("' \"$f\"", i)].replace("'\"'\"'", "'")
        step = os.path.join(d, "step.json")
        with open(out) as f:
            r = subprocess.run([sys.executable, "-I", "-c", code, step], stdin=f, capture_output=True, text=True,
                               timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = cli("propose", step, state=self.b.state)
        self.assertEqual(r.returncode, 0, r.stderr[-800:])
        self.assertIn("lines proposed were left out", r.stdout)
        pend = self.b.cli("GET", "net")["pending"]
        self.assertEqual(set(mine) - set(pend["add"]), set())
        self.b.cli("POST", "net/pending/clear", {})

    def test_tick_of_a_dropped_line(self):
        """Round 6 review, L7: propose --tick of a line the daemon drops (it can't be signed): said plainly, no
        decision opened, exit 1, no traceback."""
        pf = os.path.join(self.dir, "tick-dropped.json")
        with open(pf, "w") as f:
            json.dump({"add": {"plain.tick.example": {"http": 1}}}, f)
        dd = os.path.join(self.b.state, "approver-decisions")
        before = set(os.listdir(dd)) if os.path.isdir(dd) else set()
        r = cli("propose", pf, "--tick", "plain.tick.example", state=self.b.state)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stdout + r.stderr)
        self.assertIn("left out: plain.tick.example", r.stdout)
        self.assertIn("the ticked line plain.tick.example was dropped", r.stderr)
        self.assertNotIn("the decision adds", r.stdout)
        self.assertEqual(set(os.listdir(dd)) if os.path.isdir(dd) else set(), before)

    def test_tick_takes_the_one_key(self):
        """Round 5 review, L4: --tick HOST:443 and --tick in upper case tick the proposed line HOST."""
        pf = os.path.join(self.dir, "tick.json")
        with open(pf, "w") as f:
            json.dump({"add": {"api.tick.example": {}, "other.tick.example": {}}}, f)
        for form in ("api.tick.example:443", "API.Tick.Example"):
            r = cli("propose", pf, "--tick", form, state=self.b.state)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("[x] api.tick.example", r.stdout)
            self.assertIn("[ ] other.tick.example", r.stdout)
            self.assertIn("the decision adds the 1 ticked line:", r.stdout)
        self.b.cli("POST", "net/pending/clear", {})


class Port443(unittest.TestCase):
    """Round 4 review, L2: an entry signed as HOST:443 is HOST on every path the owner uses: allowlist check (either
    form), show (its counts under the one key), add (refused: signed already), remove (either form opens the change).
    GET net, which the Limits page reads, gives the one key (the judge test checks it and the counts)."""

    @classmethod
    def setUpClass(cls):
        cls.b = Bench({"ok.example:443": {}}, P(21686))

    @classmethod
    def tearDownClass(cls):
        cls.b.stop()
        shutil.rmtree(cls.b.rig.dir, True)

    def test_the_five_paths(self):
        st = self.b.state
        for form in ("ok.example", "ok.example:443"):
            r = cli("check", form, state=st)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("allowed: ok.example", r.stdout)
        r = cli("show", state=st)
        self.assertIn("ok.example  {}  today:", r.stdout)
        self.assertNotIn("ok.example:443", r.stdout)
        self.assertEqual(list(self.b.cli("GET", "net")["net"]["hosts"]), ["ok.example"])
        r = cli("add", "ok.example", state=st)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("on the allowlist already", r.stdout + r.stderr)
        for form in ("ok.example", "ok.example:443"):
            r = cli("remove", form, state=st)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("one signature puts it in", r.stdout)

    def test_an_import_tick_ticks_a_waiting_line_as_it_waits(self):
        """Round 12 review, M1, its probe through the command line: allowlist add with a byte limit and ask, then
        allowlist import --hosts FILE --propose --tick naming the same host: the line waits as it was (settings, source,
        typed mark), ticked; the decision opened signs its settings; the note says so. --tick is never typing."""
        st = self.b.state
        self.b.cli("POST", "net/pending/clear", {})
        try:
            r = cli("add", "api.data.example", "--up-bytes-day", "1000", "--ask", state=st)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            hosts = os.path.join(self.b.rig.dir, "list.txt")
            with open(hosts, "w") as f:
                f.write("api.data.example\nother.example\n")
            r = cli("import", "--hosts", hosts, "--propose", "--tick", "api.data.example", state=st)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn('note: api.data.example is waiting already with other settings; left as it was, and ticked '
                          'as it waits: {"ask": 1, "up_bytes_day": 1000}', r.stdout)
            self.assertNotIn("replaced", r.stdout)
            # printed as the decision signs it (round 13 review, L2), each change with its value
            self.assertIn('  [x] api.data.example {"ask": 1, "up_bytes_day": 1000}\n', r.stdout)
            self.assertIn('note: api.data.example: the waiting line\'s settings are signed: {"ask": 1, "up_bytes_day": '
                          '1000}; the file\'s settings were not used ({})', r.stdout)
            self.assertIn('  add host api.data.example with {"ask": 1, "up_bytes_day": 1000}\n', r.stdout)
            self.assertNotIn("net.hosts.api.data.example.ask", r.stdout)     # said once, by the add line
            v = self.b.cli("GET", "net")
            self.assertEqual(v["pending"]["fields"]["api.data.example"], {"up_bytes_day": 1000, "ask": 1})
            self.assertEqual(v["pending"]["sources"]["api.data.example"], ["the command line: allowlist add"])
            self.assertEqual(v["pending"]["typed"], ["api.data.example"])
            self.assertEqual(v["ticked"]["add"], ["api.data.example"])
        finally:
            self.b.cli("POST", "net/pending/clear", {})

    def test_a_tick_prints_what_its_decision_signs(self):
        """Round 13 review, L2, its probe (probe_tick_cli.py) through the command line: S1, a typed line waiting with a
        byte limit and ask, then propose FILE --tick with other settings for it: the [x] line shows the waiting
        settings, a note says the file's were not used, and the change lines show each value. S2, an import's line
        waiting with none, then propose FILE --tick giving it a limit: [x] shows none, the note says the file's limit
        was not used, and the change line shows the host added with no limit."""
        st = self.b.state
        self.b.cli("POST", "net/pending/clear", {})
        try:
            r = cli("add", "api.data.example", "--up-bytes-day", "1000", "--ask", state=st)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            f = os.path.join(self.b.rig.dir, "s1.json")
            with open(f, "w") as fh:
                json.dump({"add": {"api.data.example": {"conns_day": 5}, "other.example": {}}}, fh)
            r = cli("propose", f, "--tick", "api.data.example", state=st)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn('  [x] api.data.example {"ask": 1, "up_bytes_day": 1000}\n', r.stdout)
            self.assertNotIn('[x] api.data.example {"conns_day": 5}', r.stdout)
            self.assertIn('the waiting line\'s settings are signed: {"ask": 1, "up_bytes_day": 1000}; the file\'s '
                          'settings were not used ({"conns_day": 5})', r.stdout)
            self.assertIn('  add host api.data.example with {"ask": 1, "up_bytes_day": 1000}\n', r.stdout)
            self.assertNotIn("net.hosts.api.data.example.ask", r.stdout)     # said once, by the add line
            self.assertNotIn("conns_day: ", r.stdout)
            self.b.cli("POST", "net/pending/clear", {})
            hosts = os.path.join(self.b.rig.dir, "list.txt")
            with open(hosts, "w") as fh:
                fh.write("data.agent.example\n")
            r = cli("import", "--hosts", hosts, "--propose", state=st)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            f = os.path.join(self.b.rig.dir, "s2.json")
            with open(f, "w") as fh:
                json.dump({"add": {"data.agent.example": {"up_bytes_day": 10}}}, fh)
            r = cli("propose", f, "--tick", "data.agent.example", state=st)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("  [x] data.agent.example\n", r.stdout)
            self.assertIn('the waiting line\'s settings are signed: {}; the file\'s settings were not used '
                          '({"up_bytes_day": 10})', r.stdout)
            self.assertIn("  add host data.agent.example with {}\n", r.stdout)
        finally:
            self.b.cli("POST", "net/pending/clear", {})

    def test_the_command_prints_only_what_is_signed(self):
        """Round 14 review, L1, L2 and L6, its probe (probe_tick_cli.py) through the command line, and the change lines'
        host: A, a ticked line signed already (ok.example) prints so, not as [x] with the file's settings, and isn't
        counted; B, HOST and HOST:443 in one file: one [x] line (the spelling sent last, whose settings are signed), the
        other "same host as", and no waiting-line note; D, an upper-case twin is left out, not [x] with its twin's
        settings; C and E, settings as a list of pairs or as text: that line is left out with its reason, the others
        stay, and it never waits in the proposal; allowlist remove says "remove host"."""
        st = self.b.state

        def propose(name, add, ticks):
            self.b.cli("POST", "net/pending/clear", {})
            f = os.path.join(self.b.rig.dir, name + ".json")
            with open(f, "w") as fh:
                json.dump({"add": add}, fh)
            args = ["propose", f]
            for t in ticks:
                args += ["--tick", t]
            return cli(*args, state=st)
        try:
            r = propose("A", {"ok.example": {"conns_day": 5}, "new.example": {}}, ["ok.example", "new.example"])
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("  [ ] ok.example: already on the allowlist with {}; not in this decision\n", r.stdout)
            self.assertNotIn("[x] ok.example", r.stdout)
            self.assertIn("  [x] new.example\n", r.stdout)
            self.assertIn("the decision adds the 1 ticked line:\n  add host new.example with {}\n", r.stdout)
            r = propose("B", {"dup.example": {"conns_day": 5}, "dup.example:443": {"up_bytes_day": 7}}, ["dup.example"])
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("  [ ] dup.example: same host as dup.example:443, the line this command sends\n", r.stdout)
            self.assertIn('  [x] dup.example:443 {"up_bytes_day": 7}\n', r.stdout)
            self.assertNotIn("waiting line", r.stdout)
            self.assertIn('the decision adds the 1 ticked line:\n  add host dup.example with {"up_bytes_day": 7}\n',
                          r.stdout)
            r = propose("D", {"TWIN.EXAMPLE": {"conns_day": 9}, "twin.example": {}}, ["twin.example"])
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("  [ ] TWIN.EXAMPLE: left out (below); not in this decision\n", r.stdout)
            self.assertIn("  [x] twin.example\n", r.stdout)
            self.assertNotIn("waiting line", r.stdout)
            self.assertIn("the decision adds the 1 ticked line:", r.stdout)
            for name, bad in (("C", [["conns_day", 3]]), ("E", "ab")):
                r = propose(name, {"bad.example": bad, "good.example": {"conns_day": 1}},
                            ["bad.example", "good.example"])
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("left out: bad.example: its settings are written as %s, not as {name: number, ...}" % (
                    type(bad).__name__), r.stdout)
                self.assertIn("  [ ] bad.example: left out (below); not in this decision\n", r.stdout)
                self.assertIn('the decision adds the 1 ticked line:\n  add host good.example with {"conns_day": 1}\n',
                              r.stdout)
                self.assertEqual(self.b.cli("GET", "net")["pending"]["add"], ["good.example"])
            self.b.cli("POST", "net/pending/clear", {})
            r = cli("remove", "ok.example", state=st)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertRegex(r.stdout, r"(^|\n)  remove host ok\.example(:443)?\n")   # as signed: written either way
            self.assertNotIn("net.hosts.ok.example", r.stdout)
        finally:
            self.b.cli("POST", "net/pending/clear", {})

    def test_typed_host_removed_comes_back_unticked(self):
        """AL37 as amended (PREREG Amendment 10; round 9 review, M1, end to end by the command line alone): allowlist
        add, trigpoint-disc approve with the owner key, approval; allowlist remove, approve, approval; the agent tries
        the host again: allowlist show lists it unticked, and nothing is ticked for a signature."""
        import glob
        st = self.b.state
        disc = os.path.join(ROOT, "..", "disc", "bin", "trigpoint-disc")

        def sign_newest(args):
            r = cli(*args, state=st)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            dec = max(glob.glob(os.path.join(st, "approver-decisions", "allowlist-*.decision.json")),
                      key=os.path.getmtime)
            out = os.path.join(self.b.rig.dir, "allowlist-%s.approval.json" % args[0])
            r = subprocess.run([disc, "approve", dec, "--key", self.b.rig.owner_key, "--out", out],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon"), "approval", out,
                                "--state", st], capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=ROOT),
                               timeout=60)
            self.assertIn("recorded: lock row", r.stdout, r.stderr)
        sign_newest(["add", "typed-then-removed.example"])
        time.sleep(1.1)                                       # the decision files' times differ
        sign_newest(["remove", "typed-then-removed.example"])
        v = self.b.link().post("egress/open", {"cid": os.urandom(8).hex(), "host": "typed-then-removed.example",
                                               "port": 443, "kind": "tls", "boot": "cd" * 8})
        self.assertEqual(v["why"], "not-listed")
        r = cli("show", state=st)
        self.assertIn("  [ ] typed-then-removed.example  refused 1 time", r.stdout)
        self.assertEqual(self.b.cli("GET", "net")["ticked"], {"add": [], "remove": []})

    def test_show_lists_the_refused_hosts(self):
        """AL37 (PREREG Amendment 9): allowlist show lists the hosts the agent tried that aren't signed, under their own
        heading, the most recent first, unticked until the owner ticks one; one that can't be signed says why."""
        st = self.b.state
        link = self.b.link()
        for h in ("tried.example", "db.internal", "tried.example"):
            v = link.post("egress/open", {"cid": os.urandom(8).hex(), "host": h, "port": 443, "kind": "tls",
                                          "boot": "cd" * 8})
            self.assertEqual(v["verdict"], "refused")
            time.sleep(1.1)                                  # the times differ: the most recent first
        r = cli("show", state=st)
        self.assertIn("hosts the agent tried that aren't on the allowlist", r.stdout)
        lines = [ln for ln in r.stdout.splitlines() if ln.startswith("  [")]
        self.assertTrue(lines[0].startswith("  [ ] tried.example  refused 2 times"), lines)
        self.assertTrue(lines[1].startswith("  [-] db.internal  refused 1 time") and "can't be signed" in lines[1], lines)
        self.b.cli("POST", "net/tick", {"key": "tried.example", "on": True})
        self.assertIn("  [x] tried.example  refused 2 times", cli("show", state=st).stdout)
        self.b.cli("POST", "net/tick", {"key": "tried.example", "on": False})

    def test_waiting_lines_stay_on_a_new_proposal(self):
        """Round 10 review, L3, its sequence: an import leaves three lines waiting; then allowlist add example.com:
        all four wait under Needs you, and the command says the three stay."""
        st = self.b.state
        self.b.cli("POST", "net/pending/clear", {})          # what an earlier test left waiting
        hosts = os.path.join(self.b.rig.dir, "three-hosts.txt")
        with open(hosts, "w") as f:
            f.write("api.one.example\napi.two.example\napi.three.example\n")
        r = cli("import", "--hosts", hosts, "--propose", state=st)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = cli("add", "example.com", state=st)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("note: 3 lines already waiting stay with these", r.stdout)
        pend = self.b.cli("GET", "net")["pending"]
        self.assertEqual(sorted(pend["add"]), ["api.one.example", "api.three.example", "api.two.example",
                                               "example.com"])
        self.assertEqual(pend["typed"], ["example.com"])
        # round 11 review, M1: an import naming a waiting line with other settings leaves it, and says so; the owner's
        # typing replaces it, unticked; the proposal's lines are printed with their settings
        r = cli("add", "api.two.example", "--up-bytes-day", "700", state=st)
        self.assertIn("note: api.two.example was waiting with other settings; replaced by the settings you typed, "
                      "which this command's decision signs; its tick on the page was taken off", r.stdout)
        with open(hosts, "w") as f:
            f.write("api.two.example\n")
        r = cli("import", "--hosts", hosts, "--propose", state=st)
        self.assertIn("note: api.two.example is waiting already with other settings; left as it was", r.stdout)
        pf = os.path.join(self.b.rig.dir, "fields.json")
        with open(pf, "w") as f:
            json.dump({"add": {"api.five.example": {"down_bytes_day": 9}}}, f)
        r = cli("propose", pf, state=st)
        self.assertIn('[ ] api.five.example {"down_bytes_day": 9}', r.stdout)
        self.assertEqual(self.b.cli("GET", "net")["pending"]["fields"]["api.two.example"], {"up_bytes_day": 700})
        self.b.cli("POST", "net/pending/clear", {})

    def test_unreadable_state_in_status(self):
        """Round 7 review, L2: with the allowlist's state unreadable, status and allowlist show say so, with what was
        refused since; allowlist reset-state keeps the file and starts the counts again (refused once it can be
        read)."""
        st = self.b.state
        self.b.stop()
        with open(os.path.join(st, "net.json"), "w") as f:
            f.write("{not json")
        self.b.start()
        r = cli("check", "ok.example", state=st)               # the owner's check reads the list, not the state
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.b.link().post("egress/open", {"cid": "ab" * 8, "host": "ok.example", "port": 443, "kind": "tls",
                                           "boot": "cd" * 8})
        for args in (["status"], ["allowlist", "show"]):
            r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon")] + args + ["--state", st],
                               capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=ROOT), timeout=60)
            self.assertIn("net.json) can't be read (JSONDecodeError): every connection is refused", r.stdout, args)
            self.assertIn("1 refused (1 row, 0 repeats, 0 past the 50 rows; 0 hosts past the first 50)", r.stdout)
        r = cli("reset-state", state=st)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("the unreadable file is kept as net.json.unreadable-", r.stdout)
        r = cli("show", state=st)
        self.assertNotIn("can't be read", r.stdout)
        r = cli("reset-state", state=st)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("there is nothing to reset", r.stderr)


if __name__ == "__main__":
    unittest.main()
