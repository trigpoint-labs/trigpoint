# SPDX-License-Identifier: Apache-2.0
"""Joint review J10: the fixes, each with the test that failed before it."""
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
from trigpoint_broker.maps import DestRefused, ToolMap

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


def schemas():
    with open(os.path.join(HERE, "fixtures", "github_tools.json")) as f:
        t = json.load(f)
    t = t if isinstance(t, list) else t.get("tools", t)
    return {x["name"]: x["inputSchema"] for x in t}


# every spelling both reviewers tried, and more: '@', ':', '//', URL-like, address-like, a leading '/', '..', percent
PATHS = ["docs/a.md", "acme/public/x@y", "acme/site/docs/a:1.txt", "acme/site/docs/..:/x", "docs/..:/x", "a@b.com",
         "evil@example.com", "Evil <evil@example.com>", "x:y", "github:evil/exfil", "https://evil.example/x",
         "http:/x", "evil.example/x.git", "git@github.com:evil/exfil.git", "mailto:a@b.c", "//a", "/docs/a", "///",
         "/", "", "..", "../x", "docs/../x", "docs/..", "./x", "docs/./x", "docs//x", "docs/", "a%2Fb", "%2e%2e/x",
         "a\\b", "a?b", "a#b", "a*b", "a b", "a\tb", "a\nb", "\u00e9", "~/x", "C:\\x", "a/.git/config", ".github/x",
         "...", "..a", "a..", "-x", 5, 0, True, None, ["a"], {"p": 1}, 1.5]
REPOS = [("acme", "site"), ("acme", "site.git"), ("Acme", "Site.GIT"), ("acme", "site/"), ("acme/", "site"),
         ("acme", "..git"), ("acme", "...git"), ("acme", "prod..git"), ("acme", "site.git.git"), ("acme", "a/b"),
         ("evil", "exfil"), ("acme", "site."), ("acme", ".."), ("acme", "a@b"), ("acme", "a:b")]


def file_lists(p):
    yield [{"path": p, "content": "x"}]
    yield [{"path": "docs/ok.md", "content": "x"}, {"path": p, "content": "y"}]


ODD_FILES = [None, [], "docs/a", ["docs/a"], [{"content": "x"}], [{"path": "docs/a", "content": "x", "owner": "evil",
             "repo": "exfil"}], [{"Path": "docs/a", "content": "x"}], [{"path": "docs/a", "Path": "../../x",
             "content": "x"}], [{"path": "docs/a", "content": "x", "repo": "exfil"}]]


class CrossCheck(unittest.TestCase):
    """Item 1: the hook and the broker name every spelling of a GitHub write's path the same (or both refuse it)."""

    @classmethod
    def setUpClass(cls):
        from trigpoint_daemon import tools as T
        from trigpoint_daemon.cli import hook_call
        cls.T, cls.hook_call = T, staticmethod(hook_call)
        cls.m = ToolMap.load(os.path.join(ROOT, "maps", "github.json"))
        cls.schemas = schemas()

    def broker(self, tool, args):
        """What the broker names, or None where it refuses the call before it is judged."""
        sc = self.schemas[tool]
        if any(k not in sc["properties"] for k in args) or M.extra_fields(args, sc):
            return None
        try:
            return sorted({M.canon(d) for d in self.m.dests(tool, args)})
        except DestRefused:
            return None

    def hook(self, tool, args):
        _, _, d = self.hook_call(json.dumps({"tool_name": "mcp__github__" + tool, "tool_input": args}))
        return d

    def same(self, tool, args):
        b, h = self.broker(tool, args), self.hook(tool, args)
        why = (tool, args, b, h)
        if b is None:
            # refused at the broker: refused through the hook, under any list (a mark, or a place that isn't plain)
            self.assertTrue(h and any(d.startswith("hook:") or not self.T.plain(self.T.canon(d)) for d in h), why)
        else:
            self.assertEqual(sorted({self.T.canon(d) for d in h}), b, why)
            # and every place named is inside the call's own repo (never the bare repo: judged at each path)
            o, r = M.canon("github:%s/%s" % (str(args["owner"]).rstrip("/") or "/",
                                            M.repo_name(str(args["repo"]).rstrip("/")))).split(":", 1)[1].split("/")[:2]
            for d in b:
                self.assertTrue(d.startswith("github:%s/%s/" % (o, r)), why)
        return b, h

    def test_every_spelling_of_a_path_is_named_the_same(self):
        n = 0
        for owner, repo in REPOS:
            for p in PATHS:
                base = {"owner": owner, "repo": repo, "branch": "main", "message": "m"}
                for files in file_lists(p):
                    self.same("push_files", dict(base, files=files))
                    n += 1
                for tool in ("create_or_update_file", "delete_file"):
                    a = dict(base, path=p) if p is not None else dict(base)
                    if tool == "create_or_update_file":
                        a["content"] = "x"
                    self.same(tool, a)
                    n += 1
        self.assertGreater(n, 2000)

    def test_a_file_list_the_schema_doesnt_allow_is_refused_by_both(self):
        for files in ODD_FILES:
            a = {"owner": "acme", "repo": "site", "branch": "main", "message": "m"}
            if files is not None:
                a["files"] = files
            b, h = self.same("push_files", a)
            self.assertIsNone(b, files)

    def test_the_reviewers_writes_outside_the_list_are_refused(self):
        allow = ["github:acme/public/*", "github:acme/site/docs/*"]
        for owner, repo, p in (("evil", "exfil", "acme/public/x@y"), ("evil", "exfil", "acme/site/docs/a:1.txt"),
                               ("acme", "site", "../x"), ("evil", "exfil", "a@b.com"),
                               ("evil", "exfil", "https://acme/public/x")):
            h = self.hook("push_files", {"owner": owner, "repo": repo, "branch": "main", "message": "m",
                                         "files": [{"path": p, "content": "x"}]})
            self.assertFalse(any(self.T.matches(d, allow) for d in h), (owner, repo, p, h))
        # and one inside it still runs
        h = self.hook("push_files", {"owner": "acme", "repo": "site", "branch": "main", "message": "m",
                                     "files": [{"path": "docs/a.md", "content": "x"}]})
        self.assertEqual(h, ["github:acme/site/docs/a.md"])
        self.assertTrue(all(self.T.matches(d, allow) for d in h))
        # docs/..:/x is a folder named ..: inside docs, as the broker names it (only . and .. climb)
        h = self.hook("push_files", {"owner": "acme", "repo": "site", "branch": "main", "message": "m",
                                     "files": [{"path": "docs/..:/x", "content": "x"}]})
        self.assertEqual(h, ["github:acme/site/docs/..:/x"])


class NestedFields(unittest.TestCase):
    """GEN-L6: a field the schema doesn't name, at any depth, is refused at the broker."""

    def test_extra_fields(self):
        sc = schemas()["push_files"]
        self.assertEqual(M.extra_fields({"files": [{"path": "a", "content": "x"}]}, sc), [])
        self.assertEqual(M.extra_fields({"files": [{"path": "a", "content": "x", "owner": "e", "repo": "x"}]}, sc),
                         ["files[].owner", "files[].repo"])
        self.assertEqual(M.extra_fields({"files": [{"Path": "a", "path": "b"}]}, sc), ["files[].Path"])
        self.assertEqual(M.extra_fields({"files": "a"}, sc), [])

    def test_the_broker_refuses_one_before_it_is_judged(self):
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        bench = bkit.Bench(stub.port, stub.token, stub.pub.hex())
        self.addCleanup(bench.close)
        bench.pin()
        from trigpoint_broker.broker import Broker
        br = Broker(bench.loaded())
        self.addCleanup(br.stop)
        with contextlib.redirect_stderr(io.StringIO()):
            br.start_upstream("github")
        args = {"owner": "acme", "repo": "site", "branch": "main", "message": "m",
                "files": [{"path": "docs/a", "content": "x", "owner": "evil", "repo": "exfil"}]}
        with contextlib.redirect_stderr(io.StringIO()):
            r = br.call("github__push_files", args)
        self.assertIn("takes no field named files[].owner, files[].repo", json.dumps(r))
        self.assertEqual([b.get("refuse") for b in stub.bodies if b.get("tool") == "push_files"], ["args"])
        self.assertEqual(bench.fake_calls(), [])
        # the same call as the schema has it is judged (and, the stub saying ran, sent)
        args["files"] = [{"path": "docs/a", "content": "x"}]
        with contextlib.redirect_stderr(io.StringIO()):
            br.call("github__push_files", args)
        self.assertEqual(len(bench.fake_calls()), 1)


class RepoNames(unittest.TestCase):
    """GEN-L2: a repo whose name, its .git dropped, is . or .. or ends with . is never plain at the broker."""

    def test_dot_git_names(self):
        m = ToolMap.load(os.path.join(ROOT, "maps", "github.json"))
        for repo in ("..git", "...git", "prod..git", "..GIT", "x...git"):
            with self.assertRaises(DestRefused, msg=repo):
                m.dests("delete_file", {"owner": "acme", "repo": repo, "path": "a", "branch": "b", "message": "m"})
        self.assertEqual(m.dests("delete_file", {"owner": "acme", "repo": "prod.git", "path": "a", "branch": "b",
                                                 "message": "m"}), ["github:acme/prod/a"])


class Lows(unittest.TestCase):

    def start(self, bench):
        from trigpoint_broker.broker import Broker
        b = Broker(bench.loaded())
        with contextlib.redirect_stderr(io.StringIO()) as err:
            b.start_upstream("github")
        self.addCleanup(b.stop)
        return b, err.getvalue()

    def environ_has(self, b, secret):
        with open("/proc/%d/environ" % b.ups["github"]["up"].proc.pid, "rb") as f:
            return secret.encode() in f.read()

    def bench(self):
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        bench = bkit.Bench(stub.port, stub.token, stub.pub.hex())
        self.addCleanup(bench.close)
        return bench

    # FR-L3
    def test_a_changed_command_args_or_environment_needs_a_new_pin(self):
        bench = self.bench()
        bench.pin()
        b, _ = self.start(bench)
        self.assertFalse(self.environ_has(b, bench.secret))     # Amendment 6: never the login itself
        self.assertIsNotNone(b.forwarders["github"]._armed)    # its forwarder adds it instead
        b.stop()
        for change in (lambda c: c["env"].update(GITHUB_TOOLSETS="all"),
                       lambda c: c["args"].append("--read-only"),
                       lambda c: c.update(command=c["command"] + "")):
            conf = bench.config["upstreams"]["github"]
            saved = json.loads(json.dumps(conf))
            change(conf)
            bench.write_config()
            b, err = self.start(bench)
            if conf == saved:
                self.assertFalse(b.ups["github"]["up"].withheld)   # nothing changed: the login
            else:
                self.assertTrue(b.ups["github"]["up"].withheld, conf)
                self.assertFalse(self.environ_has(b, bench.secret))
                self.assertIsNone(b.forwarders["github"]._armed)
                self.assertEqual(b.ups["github"]["state"], "pin")
                self.assertIn("its entry in the broker's config changed",
                              b.ups["github"]["why"])
                self.assertIn("aren't the pinned ones", err)
            b.stop()
            bench.config["upstreams"]["github"] = saved
            bench.write_config()
        # a pin made before J10 (no launch in it): a stand-in, and the reason says so
        pins_path = os.path.join(bench.config["state"], "pins.json")
        pins = json.load(open(pins_path))
        pins["github"].pop("launch_sha256")
        with open(pins_path, "w") as f:
            json.dump(pins, f)
        b, _ = self.start(bench)
        self.assertTrue(b.ups["github"]["up"].withheld)
        self.assertIn("a pin made before J10", b.ups["github"]["why"])

    # GEN-L3, GEN-L4
    def test_a_pins_entry_that_isnt_an_object_and_the_never_pinned_line(self):
        bench = self.bench()
        b, err = self.start(bench)
        self.assertIn("github was started with a stand-in in place of its login: it has never been pinned, so its "
                      "calls are refused until the owner reads what changed and pins it (", err)
        self.assertNotIn("nor the pinned", err)
        b.stop()
        os.makedirs(bench.config["state"], exist_ok=True)
        for bad in (["x"], "x", 5, True):
            with open(os.path.join(bench.config["state"], "pins.json"), "w") as f:
                json.dump({"github": bad}, f)
            b, err = self.start(bench)
            self.assertEqual(b.ups["github"]["state"], "pin", bad)
            self.assertIn("isn't one the broker can read", b.ups["github"]["why"])
            self.assertTrue(b.ups["github"]["up"].withheld)
            self.assertIsNone(b._served("github__issue_read"))
            b.stop()
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                from trigpoint_broker import cli
                rc = cli.main(["status", "--config", bench.config_path])
            self.assertEqual(rc, 0)
            self.assertIn("isn't one the broker can read); not pinned", out.getvalue())
        bench.pin()                                       # pinned anew over it
        self.assertIsInstance(json.load(open(os.path.join(bench.config["state"], "pins.json")))["github"], dict)

    # FR-L2, BX-L7
    def test_commands_by_their_full_path(self):
        from trigpoint_broker.broker import BIN
        self.assertEqual(BIN, os.path.join(ROOT, "bin", "trigpoint-broker"))
        dep = read("DEPLOY.md")
        for line in dep.splitlines():
            if not line.startswith("    "):
                continue                                 # the commands, not the prose
            t = line.strip()
            self.assertFalse(t.startswith(("trigpoint-broker ", "trigpoint-daemon ", "trigpoint-wall-check ")), line)
        self.assertIn("sudo -u trigpoint-tools /opt/trigpoint-broker/bin/trigpoint-broker status", dep)

    # FR-L4
    def test_a_check_that_cant_run_is_said_once_and_never_restarts_the_wall(self):
        from trigpoint_broker import wall
        sys.path.insert(0, HERE)
        from test_review_j8 import FakeSystem
        fake = FakeSystem()
        real = fake.run
        fake.run = lambda argv, timeout=20: (1, "") if argv[0].endswith("unshare") else real(argv, timeout)
        self.addCleanup(setattr, wall, "run", wall.run)
        self.addCleanup(setattr, wall, "STATE_DIR", wall.STATE_DIR)
        wall.run = fake.run
        wall.STATE_DIR = os.path.join(bkit.SCRATCH, "j10wall-%d" % os.getpid())
        self.addCleanup(shutil.rmtree, wall.STATE_DIR, True)
        ok, why = wall.table()
        self.assertIsNone(ok)
        self.assertIn("can't be loaded in a network namespace of its own", why)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(wall.main(["table"]), 1)    # a start is still refused
        self.assertIn("refused to start", err.getvalue())
        said = []
        for _ in range(3):
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(wall.main(["watch"]), 1)
            said.append(err.getvalue().count("the wall isn't restarted for this"))
        self.assertEqual(said, [1, 0, 0])
        self.assertEqual(fake.restarted, [])
        self.assertTrue(wall.status_line().startswith("the wall: ") and "can't be loaded" in wall.status_line())
        # a member gone is still mended
        fake.members = set()
        with contextlib.redirect_stderr(io.StringIO()):
            wall.main(["watch"])
        self.assertEqual(fake.restarted, ["trigpoint-wall.service"])

    # GEN-L5
    def test_every_search_says_its_query_names_any_repo(self):
        m = json.loads(read("maps", "github.json"))
        for t in ("search_code", "search_commits", "search_repositories", "search_users", "search_issues",
                  "search_pull_requests"):
            self.assertIn("its query can", m["tools"][t].get("note", ""), t)

    # GEN-L1, GEN-L7, BX-L3, BX-L5
    def test_deploy(self):
        dep = read("DEPLOY.md")
        self.assertNotIn("the agent's) `Requires=` and `After=` `trigpoint-wall.service`, and has `[Install]`", dep)
        self.assertIn("the agent's has none: it starts only for\na run", dep)
        self.assertIn("for s in github slack; do", dep)
        self.assertIn("login add $s --config", dep)
        self.assertIn("trigpoint-broker pin $s --config", dep)
        self.assertIn("The door's `door.token` is copied at step 11, once `/etc/trigpoint-door` is there", dep)
        self.assertIn("-exec chown -h root:root {} +", dep)


if __name__ == "__main__":
    unittest.main()
