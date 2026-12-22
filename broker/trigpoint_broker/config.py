# SPDX-License-Identifier: Apache-2.0
"""The broker's config: written by the owner, owned by root, read by the broker's user.

    {"address": "127.0.0.1:783",
     "state": "/srv/trigpoint-tools/state",
     "store": "/srv/trigpoint-tools/store",
     "daemon": {"port": 782, "token_file": "/srv/trigpoint-tools/broker.token",
                "answer_pub": "/srv/trigpoint-tools/answer.pub"},
     "upstreams": {
       "github": {"command": "/opt/github-mcp-server/github-mcp-server", "args": ["stdio"],
                  "login": "github", "token_env": "GITHUB_PERSONAL_ACCESS_TOKEN",
                  "map": "/opt/trigpoint-broker/maps/github.json",
                  "account": "the-logins-own-user-name",
                  "forward": {"service": "github", "port": 786, "mark": 1926}}},
     "egress_proxy": "127.0.0.1:785"}

The broker listens on the loopback only. An upstream's name is the server's name on the tool list (github), and the
agent sees its tools as <name>__<tool> under the broker's one server. Its login never goes in this file: it is in the
sealed store (`trigpoint-broker login add NAME`). `account`, optional: the login's own account on the service, where a
call that names no account acts (GitHub's create_repository and fork_repository with no organization); without it such
a call is refused, as one that acts in an account it doesn't name. The broker doesn't check it against the login: it is
the owner's word, as the rest of this file is. `user` (on a box, always): the OS user the server runs as, its own (one
per upstream, never root or the broker's), so it can't read the broker's state or another server's login (J5 item 4);
`home`, with it: that user's own folder (its home in the user database, 0700, the user's), outside the broker's state
and store. The broker runs a server only as a user made for it: no login shell, its home this folder, a group of its
own alone, and none of the users DEPLOY.md names for other roles (J6 item 9).

`forward` (PREREG Amendment 6): the service (github or slack) and the loopback port of the forwarder that adds the
server's login on the way out; the server is given a stand-in and that port as its API base, never the login. `mark`,
on a box: the mark the wall sets on the server's user's connections to that port, by which the forwarder knows
them (DEPLOY.md; without it, the bench's way: the caller's uid in /proc/self/net/tcp). `to`,
for a bench only: a fake service on the loopback in place of the real host. `egress_proxy`: the proxy the forwarder
reaches the services through (CONNECT only)."""
import json
import os
import re

from .forwarder import ROUTES
from .maps import SERVER
from .upstream import LAUNCH_KEYS

RESERVED = ("trigpoint", "bad", "hook", "broker", "web")
RISKY_ENV = ("PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME",
             "NODE_OPTIONS", "NODE_PATH", "DYLD_INSERT_LIBRARIES", "RUBYOPT", "PERL5OPT", "JAVA_TOOL_OPTIONS",
             "GODEBUG", "HOME", "BASH_ENV", "ENV")
ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}")


class ConfigError(Exception):
    pass


def load(path):
    with open(path) as f:
        try:
            c = json.load(f)
        except ValueError as e:
            raise ConfigError("%s isn't JSON (%s)" % (path, e))
    why = problem(c)
    if why:
        raise ConfigError(why)
    c = dict(c)
    c["_path"] = os.path.abspath(path)
    return c


def address(c):
    host, _, port = c["address"].rpartition(":")
    return host, int(port)


def problem(c):
    if not isinstance(c, dict):
        return "the config is a JSON object"
    for k in c:
        if k not in ("address", "state", "store", "daemon", "upstreams", "call_timeout_s", "ask_wait_s", "keepalive_s",
                     "header_timeout_s", "egress_proxy"):
            return "the config holds %s, which isn't part of it" % str(k)[:40]
    a = c.get("address")
    if not isinstance(a, str) or not re.fullmatch(r"127\.0\.0\.1:[0-9]{1,5}", a) or not 0 < int(a.split(":")[1]) < 65536:
        return "address is 127.0.0.1:PORT: the broker listens on this machine's loopback only"
    for k in ("state", "store"):
        if not isinstance(c.get(k), str) or not os.path.isabs(c[k]):
            return "%s is an absolute path" % k
    if os.path.abspath(c["state"]) == os.path.abspath(c["store"]):
        return "the store and the state are two folders"
    d = c.get("daemon")
    if not isinstance(d, dict) or not isinstance(d.get("port"), int) or not 0 < d["port"] < 65536 or \
            not isinstance(d.get("token_file"), str) or not isinstance(d.get("answer_pub"), str):
        return "daemon is {port, token_file, answer_pub}: the daemon's agent port, the broker's own token " \
               "(broker.token, never the hook's tools.token), and answer.pub (or its 64 hex digits)"
    for k, most in (("call_timeout_s", 3600), ("ask_wait_s", 3600), ("keepalive_s", 300), ("header_timeout_s", 60)):
        v = c.get(k, 1)
        if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= most:
            return "%s is a whole number of seconds from 1 to %d" % (k, most)
    loop = re.compile(r"127\.0\.0\.1:([0-9]{1,5})")
    if "egress_proxy" in c and not (isinstance(c["egress_proxy"], str) and loop.fullmatch(c["egress_proxy"])):
        return "egress_proxy is 127.0.0.1:PORT: the egress proxy on this machine's loopback"
    ups = c.get("upstreams")
    if not isinstance(ups, dict):
        return "upstreams is an object of servers"
    ports = [c["address"].split(":")[1]]
    for name, u in ups.items():
        if not isinstance(name, str) or not SERVER.fullmatch(name) or name in RESERVED:
            return "an upstream's name is 1 to 32 of a-z, 0-9 and - (no _), and not one of %s" % ", ".join(RESERVED)
        if not isinstance(u, dict):
            return "upstream %s is an object" % name
        for k in u:
            if k not in LAUNCH_KEYS:                     # every key is pinned (upstream.LAUNCH_KEYS: J11 item 5)
                return "upstream %s holds %s, which isn't part of one" % (name, str(k)[:40])
        if not isinstance(u.get("command"), str) or not os.path.isabs(u["command"]):
            return "upstream %s's command is an absolute path to its program (never a name looked up, npx or uvx)" \
                   % name
        if os.path.basename(u["command"]) in ("npx", "uvx", "bunx", "pipx", "npm", "env", "sh", "bash"):
            return "upstream %s's command is a runner or a shell: give the server's own program" % name
        if not isinstance(u.get("args", []), list) or not all(isinstance(x, str) for x in u.get("args", [])):
            return "upstream %s's args are a list of strings" % name
        pf = u.get("pin_files", [])
        if not isinstance(pf, list) or not all(isinstance(x, str) and os.path.isabs(x) for x in pf):
            return "upstream %s's pin_files are absolute paths" % name
        if not isinstance(u.get("map"), str) or not os.path.isabs(u["map"]):
            return "upstream %s's map is an absolute path to its tool map" % name
        if "login" in u and (not isinstance(u["login"], str) or not SERVER.fullmatch(u["login"])):
            return "upstream %s's login is a login's name in the store" % name
        if ("login" in u) != ("token_env" in u):
            return "upstream %s names a login and the environment name its server reads it from, or neither" % name
        if "token_env" in u and (not isinstance(u["token_env"], str) or not ENV_NAME.fullmatch(u["token_env"])):
            return "upstream %s's token_env is an environment variable's name" % name
        if "account" in u and (not isinstance(u["account"], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}",
                                                                                        u["account"])):
            # the login's own account on the service (its user name), where a call that names no account acts
            return "upstream %s's account is the login's own account name on the service (letters, digits, _ . -)" \
                % name
        if "user" in u and (not isinstance(u["user"], str) or not USER.fullmatch(u["user"])):
            return "upstream %s's user is the name of the OS user it runs as (its own: DEPLOY.md)" % name
        if "user" in u and u["user"] in [v.get("user") for n, v in ups.items() if n != name and isinstance(v, dict)]:
            return "upstream %s's user is another upstream's too: each runs as a user of its own" % name
        if "user" in u and "home" not in u:
            # its user's home, its own folder: the broker checks the user's home is this one (J6 item 9)
            return "upstream %s's user goes with its home, the user's own folder (home: DEPLOY.md)" % name
        if "home" in u:
            if "user" not in u:
                return "upstream %s's home is for a server with a user of its own (user)" % name
            if not isinstance(u["home"], str) or not os.path.isabs(u["home"]):
                return "upstream %s's home is an absolute path" % name
            h = os.path.abspath(u["home"])
            for k in ("state", "store"):
                top = os.path.abspath(c[k])
                if h == top or h.startswith(top + os.sep) or top.startswith(h + os.sep):
                    return "upstream %s's home is a folder of its own, never in or above the broker's %s" % (name, k)
        env = u.get("env", {})
        if not isinstance(env, dict):
            return "upstream %s's env is an object of names and values" % name
        for k, v in env.items():
            if not isinstance(k, str) or not ENV_NAME.fullmatch(k) or not isinstance(v, str):
                return "upstream %s's env holds a name or value that isn't one" % name
            if k in RISKY_ENV:
                return "upstream %s's env sets %s, which steers what code runs: the broker sets it" % (name, k)
            if k == u.get("token_env"):
                return "upstream %s's login never goes in the config: it is in the sealed store" % name
            if "forward" in u and k in FORWARD_SETS:
                return "upstream %s's env sets %s: the broker points it at its forwarder" % (name, k)
        if "forward" in u:
            f = u["forward"]
            mark = f.get("mark", 1) if isinstance(f, dict) else None
            if not isinstance(f, dict) or set(f) - {"service", "port", "to", "mark"} or f.get("service") not in ROUTES \
                    or isinstance(f.get("port"), bool) or not isinstance(f.get("port"), int) or \
                    not 0 < f["port"] < 65536 or ("to" in f and not (isinstance(f["to"], str) and loop.fullmatch(f["to"]))) \
                    or isinstance(mark, bool) or not isinstance(mark, int) or not 0 < mark < 1 << 32:
                return "upstream %s's forward is {service: %s, port: N, mark: M} (mark: the wall's mark on its " \
                       "server's connections; to: 127.0.0.1:PORT, a bench's fake service)" % (name, " or ".join(
                           sorted(ROUTES)))
            if "login" not in u:
                return "upstream %s's forward adds a login: it names one (login, token_env)" % name
            if str(f["port"]) in ports:
                return "upstream %s's forward port is the broker's or another forwarder's" % name
            ports.append(str(f["port"]))
    return None


# what a server with a forwarder may not set itself: its API base and any proxy (it reaches only the forwarder)
FORWARD_SETS = ("GITHUB_HOST", "GH_HOST", "SLACK_API_BASE", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy",
                "http_proxy", "all_proxy", "NO_PROXY", "no_proxy")
