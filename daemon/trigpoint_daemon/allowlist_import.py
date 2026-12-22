# SPDX-License-Identifier: Apache-2.0
"""allowlist import: read an agent's existing setup and propose its allowlist (ALLOWLIST_DESIGN.md section 3).

It reads, and changes nothing. It proposes each host and port it finds, with where it came from, and leaves out what
can't be signed (this machine, private addresses, wildcards) or shouldn't be (a model's API: the model goes through
the door), saying why. It prints parsed hosts and ports only, and the files and lines they came from: never a URL's
path, query or user part, a key, a rule's text or a server's name. The files it reads may be the agent's own, so every
host is a suggestion: it shows its source and starts unticked, and nothing is on the list until the owner ticks it
and signs.

Standard library only, and nothing from the disc: it runs on the owner's own machine (a Mac's Python 3.11 or later)
as well as on the box."""
import json
import os
import re
import stat
import urllib.parse

from . import net as N

FILE_MAX = 1 << 20                 # bytes read of one file
SCAN_FILES_MAX = 10000             # files read under one --scan folder
SCAN_EXT = (".py", ".ts", ".js", ".mjs", ".cjs", ".json", ".toml", ".yaml", ".yml")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache", ".tox", "dist", "build"}
URL = re.compile(r"\b(?:https?|wss?)://[^\s\"'<>()\[\]{}\\`,;]+", re.I)
ENV_LINE = re.compile(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
URL_NAMES = ("_URL", "_BASE_URL", "_HOST", "_ENDPOINT", "_API_BASE")     # as the docs give them, no more
HOSTPORT = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?")
UNCLEAN = "(a URL that doesn't parse cleanly)"
NOT_A_HOST = "(not a host)"
RECORD = "the record"         # the origin of a host the agent tried (--from-record)
ORIGINS_MAX = 5
# services an agent names by their login's name alone, with the hosts each one's own documentation gives:
# Telegram's Bot API, https://core.telegram.org/bots/api ("https://api.telegram.org/bot<token>/METHOD_NAME");
# Discord, https://discord.com/developers/docs/reference ("https://discord.com/api") and its gateway
# (https://discord.com/developers/docs/events/gateway, "wss://gateway.discord.gg");
# Slack's Web API, https://api.slack.com/web ("https://slack.com/api/METHOD"); GitHub's REST API,
# https://docs.github.com/rest ("https://api.github.com").
KNOWN = {"TELEGRAM_BOT_TOKEN": ("Telegram's Bot API", ["api.telegram.org"]),
         "DISCORD_BOT_TOKEN": ("Discord", ["discord.com", "gateway.discord.gg"]),
         "SLACK_BOT_TOKEN": ("Slack's Web API", ["slack.com"]),
         "GITHUB_TOKEN": ("GitHub's API", ["api.github.com"]),
         "GH_TOKEN": ("GitHub's API", ["api.github.com"])}
PROXY_OVERRIDES = ("TELEGRAM_PROXY", "DISCORD_PROXY")


class Found:
    def __init__(self):
        self.hosts = {}            # key (host[:port]) -> {"host", "port", "sources": [...], "origins": [...]}
        self.left = {}             # what can't be proposed, key -> {"sources", "why"}
        self.notes = []            # lines for the owner (a stdio server, a proxy override)
        self.origin = None         # the file (or the record) being read now, for the page's "tick all from" button

    def reading(self, path):
        """What follows comes from this file."""
        self.origin = _label(path)

    def url(self, url, source):
        """A URL found somewhere: its host and port, never its path, query or user part. The authority is read
        strictly: an @ after it (a login holding a / ? or #, perhaps), or a host part that isn't exactly HOST[:PORT],
        and nothing of the URL is shown or proposed."""
        m = re.match(r"\s*([A-Za-z][A-Za-z0-9+.-]*)://(.*)$", url, re.S)
        if not m:
            return
        scheme, rest = m.group(1).lower(), m.group(2)
        cut = re.search(r"[/?#]", rest)
        authority, after = (rest[:cut.start()], rest[cut.start():]) if cut else (rest, "")
        if "@" in after:
            self._left(UNCLEAN, source, "an @ after its host part (it may hold a login), so it isn't read")
            return
        hostport = authority.rpartition("@")[2]
        if any(c in hostport for c in "${}<>%") or not hostport:
            self._left("(a URL with a placeholder)", source, "a placeholder, not a host")
            return
        if not HOSTPORT.fullmatch(hostport):
            self._left(UNCLEAN, source, "its host part isn't HOST or HOST:PORT")
            return
        try:
            u = urllib.parse.urlsplit("%s://%s" % (scheme, hostport))
            host, port = u.hostname, u.port
        except ValueError:
            return
        if not host:
            return
        tls = scheme in ("https", "wss")
        if port is None:
            port = 443 if tls else 80
        if scheme in ("http", "ws"):
            # plain HTTP isn't carried in v1: never proposed (its host may be on the list over https)
            try:
                _, h = N.normalise_host(host)
                key = N.key_of(h, port)
            except ValueError:
                key = NOT_A_HOST
            self._left(key, source, N.proposable(host, port) or "plain HTTP isn't carried in this version: use https")
            return
        if not tls:
            return
        self.host(host, port, source)

    def host(self, host, port, source):
        if "*" in host:
            # shown only as *. and a host that parses: nothing else of it is echoed
            try:
                if not host.startswith("*.") or "*" in host[2:]:
                    raise ValueError
                kind, rest = N.normalise_host(host[2:])
                if kind != "name":
                    raise ValueError
                self._left("*." + rest, source, "a wildcard: name each of its hosts")
            except ValueError:
                self._left(NOT_A_HOST, source, "not a host")
            return
        try:
            kind, h = N.normalise_host(host)
        except ValueError:
            self._left(NOT_A_HOST, source, "not a host")       # never echoed: it may be anything
            return
        key = N.key_of(h, port)
        why = N.proposable(h, port)
        if why is None and N.model_api(h):
            why = "the model's API: the agent reaches its model through the door (point its base URL there)"
        if why is not None:
            if kind == "name" and "." not in h and h != "localhost":
                key = NOT_A_HOST            # a name with no dot is no public host: it may be anything, never echoed
            self._left(key, source, why)
            return
        try:
            # the signing path's own parse (round 5 review, L1): a line it would refuse (port 0, past 65535, any
            # other form it doesn't take) is never proposed, so one planted line can't block the owner's others
            if not (isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535):
                raise ValueError("port")
            N.parse_key(key)
        except (ValueError, TypeError):
            self._left(NOT_A_HOST, source, "not a line that can be signed (its port or its form)")
            return
        e = self.hosts.setdefault(key, {"host": h, "port": port, "sources": [], "origins": []})
        if source not in e["sources"]:
            e["sources"].append(source)
        if self.origin and self.origin not in e["origins"]:
            e["origins"].append(self.origin)

    def _left(self, key, source, why):
        e = self.left.setdefault(key, {"sources": [], "why": why})
        if source not in e["sources"]:
            e["sources"].append(source)

    def note(self, line):
        if line not in self.notes:
            self.notes.append(line)


def _shown(path):
    home = os.path.expanduser("~")
    return "~" + path[len(home):] if home not in ("", "/") and path.startswith(home + os.sep) else path


def _label(path):
    """A source's label: its real path (a link is named by what it points at), with the home folder as ~."""
    return _shown(os.path.realpath(path))


def read_text(path, root=None, found=None):
    """A file's text, if it is a plain file of at most FILE_MAX bytes: never a device or a pipe. With root (the folder
    the owner named), never a file whose real path is outside it: a link out of it is not read, and found says so."""
    real = os.path.realpath(path)
    if root is not None:
        r = os.path.realpath(root)
        if not (real == r or real.startswith(r.rstrip(os.sep) + os.sep)):
            if found is not None:
                found.note("%s: its real path is outside %s (a link out of it), so it wasn't read" % (
                    _shown(path), _shown(root)))
            return None
    try:
        fd = os.open(real, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > FILE_MAX:
            return None
        with os.fdopen(fd, "rb") as f:
            fd = None
            data = f.read(FILE_MAX + 1)
    finally:
        if fd is not None:
            os.close(fd)
    if len(data) > FILE_MAX:
        return None
    return data.decode("utf-8", "replace")


def _unquote(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    v = re.split(r"\s+#", v, 1)[0].strip()
    return v


# ------------------------------------------------------------------ Hermes
def read_yaml_urls(path, found, label=None, root=None):
    """The subset of YAML Hermes writes, read line by line: each value that is wholly a URL, shown by its file and line
    (never its key path). A key `mcp_servers.NAME.command` is a stdio server, said so (never its name)."""
    text = read_text(path, root, found)
    if text is None:
        return False
    found.reading(path)
    label = label or _label(path)
    stack = []                     # (indent, key)
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        item = body.startswith("- ")
        if item:
            body = body[2:].strip()
            indent += 2
        m = re.match(r"([A-Za-z0-9_.\-\"']+)\s*:(?:\s+(.*))?$", body)
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if m:
            key = m.group(1).strip("\"'")
            value = _unquote(m.group(2) or "")
            path_ = ".".join([k for _, k in stack] + [key])
            if not value or value in ("|", ">"):
                stack.append((indent, key))
                continue
            what = "an MCP server's URL" if path_.startswith("mcp_servers.") else "a URL in the config"
            if re.match(r"(?:https?|wss?)://", value, re.I):
                found.url(value, "%s:%d (%s)" % (label, n, what))
            elif len(stack) >= 2 and stack[0][1] == "mcp_servers" and key == "command":
                found.note("%s:%d: an MCP server there runs as a program (stdio): its hosts aren't in its config; "
                           "they show up as refusals (import --from-record), or put it behind the broker"
                           % (label, n))
            else:
                for u in URL.findall(value):
                    found.url(u, "%s:%d (%s)" % (label, n, what))
        else:
            for u in URL.findall(body):
                found.url(u, "%s:%d" % (label, n))
    return True


def read_env(path, found, label=None, root=None):
    """A .env file: the values of the names the docs give for an endpoint (ending _URL, _BASE_URL, _HOST, _ENDPOINT
    or _API_BASE), each a URL or a host; and the names alone (never their values) of the services the import knows. A
    value under any other name is never read."""
    text = read_text(path, root, found)
    if text is None:
        return False
    found.reading(path)
    label = label or _label(path)
    for n, line in enumerate(text.splitlines(), 1):
        m = ENV_LINE.match(line)
        if not m or line.lstrip().startswith("#"):
            continue
        name, value = m.group(1), _unquote(m.group(2))
        if name in KNOWN and value:
            what, hosts = KNOWN[name]
            for h in hosts:
                found.host(h, 443, "%s:%d: %s (%s)" % (label, n, name, what))
            continue
        if name in PROXY_OVERRIDES and value:
            found.note("%s:%d: %s is set: it replaces HTTPS_PROXY for those connections, so they would go round the "
                       "allowlist and the wall would drop them; unset it, or set it to http://127.0.0.1:788"
                       % (label, n, name))
            continue
        if not name.endswith(URL_NAMES) or not value:
            continue
        where = "%s:%d (a URL setting)" % (label, n)          # the name isn't echoed: it may be anything
        if re.fullmatch(r"(?:https?|wss?)://\S+", value, re.I):
            found.url(value, where)
        elif HOSTPORT.fullmatch(value) and "." in value and not value.startswith("["):
            h, _, p = value.partition(":")
            found.host(h, int(p) if p else 443, where)
        else:
            found._left(NOT_A_HOST, where, "not a URL or a host")
    return True


def read_hermes(folder, found):
    any_ = False
    for name in ("config.yaml", "cli-config.yaml"):
        p = os.path.join(folder, name)
        if os.path.isfile(p):
            any_ = read_yaml_urls(p, found, root=folder) or any_
    p = os.path.join(folder, ".env")
    if os.path.isfile(p):
        any_ = read_env(p, found, root=folder) or any_
    if not any_:
        found.note("%s: no Hermes config.yaml or .env read there" % _shown(folder))


# ------------------------------------------------------------------ Claude Code and MCP files
def _walk_json(v, path, found, label):
    if isinstance(v, dict):
        for k, x in v.items():
            if k == "mcpServers" and isinstance(x, dict):
                for name, srv in x.items():
                    if not isinstance(srv, dict):
                        continue
                    if isinstance(srv.get("url"), str):
                        found.url(srv["url"], "%s (an MCP server's URL)" % label)
                    elif "command" in srv:
                        found.note("%s: an MCP server there runs as a program (stdio): its hosts aren't in its "
                                   "config; they show up as refusals (import --from-record), or put it behind the "
                                   "broker" % label)
            elif k == "permissions" and isinstance(x, dict):
                for rule in x.get("allow") or []:
                    m = re.fullmatch(r"WebFetch\(domain:([^)]+)\)", str(rule))
                    if m:
                        found.host(m.group(1).strip(), 443, "%s (a WebFetch rule)" % label)
            elif k == "sandbox" and isinstance(x, dict):
                for d in ((x.get("network") or {}).get("allowedDomains") or []) if isinstance(
                        x.get("network"), dict) else []:
                    if isinstance(d, str):
                        found.host(d.strip(), 443, "%s (the sandbox's allowed domains)" % label)
            elif isinstance(x, (dict, list)) and len(path) < 8:
                _walk_json(x, path + [str(k)], found, label)
    elif isinstance(v, list) and len(path) < 8:
        for i, x in enumerate(v[:1000]):
            _walk_json(x, path + [str(i)], found, label)


def read_json_config(path, found, root=None):
    text = read_text(path, root, found)
    if text is None:
        return False
    try:
        v = json.loads(text)
    except ValueError:
        found.note("%s: not JSON, not read" % _shown(path))
        return False
    found.reading(path)
    _walk_json(v, [], found, _label(path))
    return True


def read_claude_code(folder, found):
    any_ = False
    for rel in (".mcp.json", ".claude.json", os.path.join(".claude", "settings.json"),
                os.path.join(".claude", "settings.local.json"), "managed-settings.json", "managed-mcp.json"):
        p = os.path.join(folder, rel)
        if os.path.isfile(p):
            any_ = read_json_config(p, found, root=folder) or any_
    if not any_:
        found.note("%s: no Claude Code settings or MCP file read there" % _shown(folder))


def read_mcp(path, found):
    if path.endswith((".yaml", ".yml")):
        read_yaml_urls(path, found)
    else:
        read_json_config(path, found)


# ------------------------------------------------------------------ code, lists
def scan(folder, found):
    """URL literals in the text files under a folder (the OpenAI Agents SDK, LangGraph and Strands name their hosts in
    code), .env files as above, and LangGraph's langgraph.json's env file."""
    count = 0
    root = os.path.realpath(folder)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            if count >= SCAN_FILES_MAX:
                found.note("%s: stopped after %d files" % (_shown(folder), SCAN_FILES_MAX))
                return
            p = os.path.join(dirpath, fn)
            if fn == ".env" or fn.startswith(".env."):
                count += 1
                read_env(p, found, root=root)
                continue
            if not fn.endswith(SCAN_EXT):
                continue
            count += 1
            if fn == "langgraph.json":
                t = read_text(p, root, found)
                try:
                    env = json.loads(t).get("env") if t else None
                except (ValueError, AttributeError):
                    env = None
                if isinstance(env, str):
                    ep = os.path.realpath(os.path.join(dirpath, env))
                    if ep.startswith(root + os.sep) and os.path.isfile(ep):
                        read_env(ep, found, "%s (langgraph.json's env)" % _label(ep), root=root)
            text = read_text(p, root, found)
            if text is None:
                continue
            found.reading(p)
            for n, line in enumerate(text.splitlines(), 1):
                for u in URL.findall(line):
                    found.url(u, "%s:%d (a URL in the code: check it)" % (_label(p), n))


def read_hosts(path, found):
    text = read_text(path)
    if text is None:
        found.note("%s: not read" % _shown(path))
        return
    found.reading(path)
    label = _label(path)
    for n, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            if not HOSTPORT.fullmatch(line):
                raise ValueError
            host, port, _ = N._split_hp(line)
        except ValueError:
            found.note("%s: line %d isn't a host" % (_shown(path), n))     # never echoed: it may be anything
            continue
        found.host(host, port, "%s:%d" % (label, n))


def from_record(found, rec):
    """The hosts the daemon refused, from its record (GET net/record): hosts the agent tried."""
    found.origin = RECORD
    for a in rec.get("add") or []:
        try:
            host, port, _ = N._split_hp(a["host"])
        except (ValueError, KeyError):
            continue
        found.host(host, port, "the record: refused %d time%s, last %s" % (
            a.get("count", 0), "" if a.get("count") == 1 else "s", a.get("last") or "?"))
    for x in rec.get("left") or []:
        found._left(x.get("host", "?"), "the record: refused %d time%s" % (
            x.get("count", 0), "" if x.get("count") == 1 else "s"), x.get("why") or "left out")


# ------------------------------------------------------------------ the result
def proposal(found, signed=()):
    """The `net.hosts` lines to add ({key: fields}), the table's rows, and each line's sources. Every line is a
    suggestion to read and tick: none starts ticked (round 3 review)."""
    add, rows = {}, []
    for key in sorted(found.hosts):
        e = found.hosts[key]
        if key in signed:
            rows.append((key, e["sources"], "signed already"))
            continue
        add[key] = {}
        rows.append((key, e["sources"], "add, if you tick it"))
    for key in sorted(found.left):
        e = found.left[key]
        rows.append((key, e["sources"], "left out: " + e["why"]))
    return add, rows


esc = N.esc          # anything outside printable ASCII, a visible escape: the CLI's table and the page's labels alike


def table(rows, notes):
    """The table the owner reads: every cell and note through esc()."""
    out = []
    rows = [(esc(k), [esc(x) for x in sources], esc(what)) for k, sources, what in rows]
    w = max([len("host:port")] + [len(r[0]) for r in rows]) if rows else 10
    out.append("%-*s  %-60s  %s" % (w, "host:port", "sources", "proposed"))
    for key, sources, what in rows:
        src = sources[0] if sources else ""
        out.append("%-*s  %-60s  %s" % (w, key, src[:60], what))
        for s in sources[1:6]:
            out.append("%-*s  %-60s" % (w, "", s[:60]))
        if len(sources) > 6:
            out.append("%-*s  ... and %d more" % (w, "", len(sources) - 6))
    for n in notes:
        out.append("note: " + esc(n))
    return "\n".join(out)



def origins(found, add):
    """{key: [origin...]}: the files (or the record) each line came from, for the page's "tick all from" buttons."""
    return {key: found.hosts[key]["origins"][:ORIGINS_MAX] for key in add}


def origin_ids(found, add):
    """{key: [id...]}: each origin's id, from its whole text (round 7 review, L3), one for each of origins()'s."""
    return {key: [N.origin_id(o) for o in found.hosts[key]["origins"][:ORIGINS_MAX]] for key in add}
