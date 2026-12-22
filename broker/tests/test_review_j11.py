# SPDX-License-Identifier: Apache-2.0
"""Joint review J11: the fixes, each with the test that failed before it."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import unittest

import bkit

from trigpoint_broker import maps as M

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


def sample(name, sc, variant):
    if "enum" in sc:
        return sc["enum"][variant % len(sc["enum"])]
    ty = sc.get("type")
    if ty == "string":
        return {"owner": "acme", "repo": "site", "path": "docs/a.md"}.get(name, "x")
    if ty in ("integer", "number"):
        return 1
    if ty == "boolean":
        return variant % 2 == 1
    if ty == "array":
        return [sample(name, sc.get("items") or {}, variant)]
    if ty == "object":
        return {k: sample(k, v, variant) for k, v in (sc.get("properties") or {}).items()
                if k in (sc.get("required") or [])}
    return "x"


# the values the map's pay_if, dest_if and account rules turn on
EXTRA = [{}, {"body": "thanks @copilot, please look"}, {"body": "&#64;Copilot fix it"}, {"reviewers": ["Copilot"]},
         {"assignees": ["copilot-swe-agent"]}, {"organization": "acme"}, {"organization": "evil"},
         {"allow_symlink_write": True}, {"allow_symlink_write": False}, {"parent_owner": "evil"},
         {"parent_owner": "evil", "parent_repo": "x"}, {"path": "site/"}, {"path": "/"}, {"user": "evil/exfil"},
         {"user": "site/"}, {"user": ""}, {"org": "evil/exfil"}, {"org": ""}, {"organization": ""}]
OWNERS = [("acme", "site"), ("..git", "site"), ("acme", "..git"), ("evil", "exfil"), ("Acme", "Site.GIT"),
          ("acme", ""), ("", "site"), ("evil/exfil", "x"), ("site/", "x"), ("acme", "site/")]


class CrossCheckAll(unittest.TestCase):
    """J11 fix reviewer L5: every served GitHub tool, through the daemon's hook and the broker's map: whatever the
    hook would let run under some list, the broker would too (the hook names every place the broker names, or marks
    the call where the broker refuses it)."""

    def test_every_served_tool(self):
        from trigpoint_daemon import tools as T
        from trigpoint_daemon.cli import hook_call
        m = M.ToolMap.load(os.path.join(ROOT, "maps", "github.json"))
        with open(os.path.join(HERE, "fixtures", "github_tools.json")) as f:
            tools = json.load(f)
        tools = tools if isinstance(tools, list) else tools.get("tools", tools)
        served = [t for t in tools if not m.hidden(t["name"])]
        self.assertEqual(len(served), 46)
        n, bad = 0, []
        for t in served:
            sc = t["inputSchema"]
            props, req = sc.get("properties") or {}, sc.get("required") or []
            for variant in range(3):
                base = {k: sample(k, props[k], variant) for k in req}
                for extra in [{}] + [{k: sample(k, props[k], variant)} for k in props if k not in req] + EXTRA:
                    if any(k not in props for k in extra):
                        continue
                    for owner, repo in OWNERS:
                        a = dict(base, **extra)
                        if "owner" in a:
                            a["owner"] = owner
                        if "repo" in a:
                            a["repo"] = repo
                        n += 1
                        try:
                            b = None if m.klass(t["name"], a) == "pay" else m.dests(t["name"], a, None)
                        except M.DestRefused:
                            b = None
                        if b is not None and M.UNNAMED in b:
                            b = None
                        _, _, h = hook_call(json.dumps({"tool_name": "mcp__github__" + t["name"], "tool_input": a}))
                        h = h or []
                        # the hook refuses it under any list (a mark, or a place no list names), or names every
                        # place the broker names: either way it never runs what the broker wouldn't
                        hook_refuses = any(x.startswith("hook:") or not T.plain(T.canon(x)) for x in h)
                        ok = hook_refuses or (b is not None and {M.canon(x) for x in b} <= {T.canon(x) for x in h})
                        if not ok:
                            bad.append((t["name"], a, b, h))
        self.assertGreater(n, 7000)
        self.assertEqual(bad[:5], [], "%d of %d" % (len(bad), n))


class Launch(unittest.TestCase):
    """Item 5: the pin covers the server's whole entry in the broker's config."""

    def test_every_config_key_is_pinned(self):
        from trigpoint_broker import config as CFG
        from trigpoint_broker.upstream import LAUNCH_KEYS
        self.assertNotIn("cwd", LAUNCH_KEYS)
        for k in ("home", "login", "account", "user", "token_env", "pin_files", "map", "env", "args", "command"):
            self.assertIn(k, LAUNCH_KEYS)
        src = read("trigpoint_broker", "config.py")
        self.assertIn("if k not in LAUNCH_KEYS", src)
        self.assertTrue(CFG.LAUNCH_KEYS is LAUNCH_KEYS)

    def start(self, bench):
        from trigpoint_broker.broker import Broker
        b = Broker(bench.loaded())
        with contextlib.redirect_stderr(io.StringIO()):
            b.start_upstream("github")
        self.addCleanup(b.stop)
        return b

    def test_another_login_or_account_needs_a_new_pin(self):
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        bench = bkit.Bench(stub.port, stub.token, stub.pub.hex(), slack=True)
        self.addCleanup(bench.close)
        bench.pin(["github"])
        b = self.start(bench)
        self.assertFalse(b.ups["github"]["up"].withheld)
        b.stop()
        for change in ({"login": "slack"}, {"account": "someone-else"}):
            conf = bench.config["upstreams"]["github"]
            saved = dict(conf)
            conf.update(change)
            bench.write_config()
            b = self.start(bench)
            self.assertTrue(b.ups["github"]["up"].withheld, change)
            with open("/proc/%d/environ" % b.ups["github"]["up"].proc.pid, "rb") as f:
                env = f.read()
            self.assertNotIn(bench.slack_secret.encode(), env)
            self.assertNotIn(bench.secret.encode(), env)
            self.assertIn("its entry in the broker's config changed", b.ups["github"]["why"])
            b.stop()
            bench.config["upstreams"]["github"] = saved
            bench.write_config()

    def test_the_words_say_what_is_covered(self):
        for f in ("README.md", "DEPLOY.md"):
            t = " ".join(read(f).split())
            self.assertIn("whole entry in the broker's config (`command`, `args`, `env`, `pin_files`, `user`, `home`, "
                          "`login`, `token_env`, `account`, `map`", t.replace("config\n", "config "), f)
        self.assertIn("command, args, env, pin_files, user, home, login, token_env, account, map",
                      read("trigpoint_broker", "cli.py").replace('"\n              "', ""))


class PinsEntries(unittest.TestCase):
    # J11 fix reviewer L2
    def test_an_odd_entry_doesnt_take_the_other_servers_tools(self):
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        bench = bkit.Bench(stub.port, stub.token, stub.pub.hex(), slack=True)
        self.addCleanup(bench.close)
        bench.pin()
        pins_path = os.path.join(bench.config["state"], "pins.json")
        pins = json.load(open(pins_path))
        pins["slack"] = ["not", "a", "pin"]
        with open(pins_path, "w") as f:
            json.dump(pins, f)
        from trigpoint_broker.broker import Broker
        b = Broker(bench.loaded())
        self.addCleanup(b.stop)
        with contextlib.redirect_stderr(io.StringIO()):
            b.start_upstream("github")
            b.start_upstream("slack")
        names = [t["name"] for t in b.tools_for_agent()]
        self.assertTrue(any(n.startswith("github__") for n in names))
        self.assertFalse(any(n.startswith("slack__") for n in names))


class Wall(unittest.TestCase):
    def setUp(self):
        from trigpoint_broker import wall
        sys.path.insert(0, HERE)
        from test_review_j8 import FakeSystem
        self.W, self.fake = wall, FakeSystem()
        self.addCleanup(setattr, wall, "run", wall.run)
        self.addCleanup(setattr, wall, "STATE_DIR", wall.STATE_DIR)
        wall.STATE_DIR = os.path.join(bkit.SCRATCH, "j11wall-%d" % os.getpid())
        self.addCleanup(shutil.rmtree, wall.STATE_DIR, True)

    # item 2
    def test_the_wall_loads_after_other_ruleset_loaders(self):
        u = read("deploy", "trigpoint-wall.service")
        after = [x for x in u.splitlines() if x.startswith("After=")][0]
        for n in ("nftables.service", "ufw.service", "netfilter-persistent.service"):
            self.assertIn(n, after)
        self.assertNotIn("docker", after)                # docker orders after the network: a cycle
        dep = read("DEPLOY.md")
        self.assertIn("grep -n 'flush ruleset' /etc/nftables.conf", dep)
        self.assertIn("systemctl disable --now nftables", dep)

    # BX-L4
    def test_a_broken_wall_file_says_nfts_words(self):
        real = self.fake.run
        self.W.run = lambda argv, timeout=20: (3, "/etc/trigpoint/wall.nft:7:1-4: Error: syntax error\n") \
            if argv[0].endswith("unshare") else real(argv, timeout)
        ok, why = self.W.table()
        self.assertIsNone(ok)
        self.assertIn("doesn't load (nft says: /etc/trigpoint/wall.nft:7:1-4: Error: syntax error)", why)

    # GEN-L5: where the namespace compare can't run, the table as the wall's unit loaded it is compared with
    def test_the_loaded_table_is_kept_and_a_fault_is_still_mended(self):
        real = self.fake.run
        self.W.run = lambda argv, timeout=20: (1, "") if argv[0].endswith("unshare") else real(argv, timeout)
        self.assertIsNone(self.W.table()[0])            # nothing kept yet: can't check
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.W.main(["loaded"]), 0)
        self.assertEqual(self.W.table(), (True, None))
        orig = self.fake.run

        def lost_a_row(argv, timeout=20):
            rc, out = orig(argv, timeout)
            if argv[0].endswith("nft") and argv[2:4] == ["list", "table"]:
                j = json.loads(out)
                j["nftables"] = j["nftables"][:-1]       # a chain gone from the live table
                j["nftables"].append({"chain": {"name": "out", "hook": "output"}})
                return rc, json.dumps(j)
            return rc, out
        self.fake.run = lost_a_row
        self.W.run = lambda argv, timeout=20: (1, "") if argv[0].endswith("unshare") else lost_a_row(argv, timeout)
        ok, why = self.W.table()
        self.assertFalse(ok)
        self.assertIn("isn't the one the wall's unit loaded", why)
        with contextlib.redirect_stderr(io.StringIO()):
            self.W.main(["watch"])
        self.assertEqual(self.fake.restarted, ["trigpoint-wall.service"])
        self.assertIn("trigpoint-wall-check loaded", read("deploy", "trigpoint-wall.service"))


class Units(unittest.TestCase):
    # item 6
    def test_the_brokers_unit_shares_no_world_writable_folder(self):
        u = read("deploy", "trigpoint-broker.service")
        self.assertIn("TemporaryFileSystem=/run/lock:", u)
        self.assertIn("-/var/crash", u)

    # rig low
    def test_squids_dns_sockets_are_on_the_loopback(self):
        sq = read("deploy", "squid.conf")
        self.assertIn("udp_incoming_address 127.0.0.1", sq)
        self.assertIn("udp_outgoing_address 127.0.0.1", sq)


class Docs(unittest.TestCase):
    def test_deploy(self):
        dep = read("DEPLOY.md")
        # item 3
        import re
        for line in dep.splitlines():
            if re.search(r"/srv/trigpoint(?![-\w])", line):
                self.assertTrue(any(w in line for w in ("before J11", "kept its files in", "/srv/trigpoint/$f", "/srv/trigpoint/state", "another stack")),
                                line)
        self.assertIn('echo "STOP: $r is there and isn\'t the daemon\'s: nothing changed"', dep)
        self.assertIn("usermod -d /srv/trigpoint-daemon trigpoint", dep)
        # item 4
        self.assertIn("systemctl restart trigpoint-daemon trigpoint-broker trigpoint-door", dep)
        self.assertIn("systemctl cat $u 2>/dev/null | grep '^# /'", dep)
        # J17 fix L2: the door's log is never moved aside (it is the door's only state)
        self.assertNotIn("events.jsonl.before-DATE", dep)
        self.assertIn("moving the log aside lifts every pause without a signed lift", dep)
        # BX-L1, BX-L6, FR L3
        start = dep[dep.index("## Starting"):]
        self.assertNotIn("trigpoint-door", start.split("\n\n")[1].split("systemctl start")[0].split("#")[-1])
        self.assertIn("install -m 0755 /opt/trigpoint-daemon/deploy/trigpoint-door /opt/trigpoint-door/bin/trigpoint-door\n", dep)
        self.assertIn("printf '#!/bin/sh\\nexit 101\\n' > /usr/sbin/policy-rc.d; chmod 0755 /usr/sbin/policy-rc.d; ours=1", dep)
        # item 1, rig lows
        self.assertIn("counts a write's\nnew places at their repo", dep)
        self.assertIn("@ISCSIADM_ABSTRACT_NAMESPACE", dep)

    def test_full_paths_and_toolsets(self):
        for f in ("broker.py", "cli.py"):
            src = read("trigpoint_broker", f)
            for bare in ("(trigpoint-broker ", ": trigpoint-broker login", "; trigpoint-broker status"):
                self.assertNotIn(bare, src, (f, bare))
        self.assertIn("/opt/trigpoint-broker/bin/trigpoint-broker pin slack", read("deploy", "trigpoint-python-note"))
        self.assertIn("context, copilot, issues, pull_requests, repos, users", read("README.md").replace("\n  ", " "))
