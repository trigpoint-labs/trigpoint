# SPDX-License-Identifier: Apache-2.0
"""The agent's tool list: a `tools` block in the owner-signed limits (DAEMON_SPEC D17).

An owner approves changes to the agent, not its everyday work. A call inside the list runs and is recorded; a call
outside it (an unlisted tool, or a destination the tool's entry doesn't name) is refused and recorded, never held for
an approval: the refused calls of a run make one "add these?" proposal at its end. Only a tool the owner marked "ask
every time" asks on each call. Sudden bursts, repeats, mass sends and a run of new destinations pause the agent once,
instead of asking call by call.

    "tools": {
      "own": ["github:acme"],                         the owner's own space: patterns are allowed inside it only
      "servers": {
        "github": {
          "get_issue":    {"class": "read", "to": ["github:acme/*"], "outside": 1},
          "create_issue": {"class": "write", "to": ["github:acme/*"]},
          "delete_repo":  {"class": "delete", "to": ["github:acme/scratch"], "ask": 1}}},
      "limits": {"calls_per_min": 120, "sends_per_run": 20, "sends_per_run_outside": 5,
                 "repeats_per_run": 10, "new_dests_per_run": 5, "asks_per_run": 5}}

Whole numbers and plain strings only, as the disc's caps hold. `class` is read, write, send, delete or pay (pay is
refused on every call in v0). `to` lists the destinations the tool may touch: named one by one, or, inside the
owner's own space, a pattern ending in `*` ("github:acme/*"). `ask` is 1 (every call) or a list of destinations it
asks for. `outside` 1: what the tool returns is outside content (issue text, messages, web pages), after which the
run's sends are held to `sends_per_run_outside`. `any` 1, on a read only: it may read anywhere (the public web, for a
reader); new places read never count as a run of new destinations, which counts writes, sends and deletes, a path
in a GitHub repo at its repo (counted_place).
"""
import hashlib
import json
import os
import re

CLASSES = ("read", "write", "send", "delete", "pay")
TOOL_FIELDS = ("class", "to", "ask", "outside", "any", "none")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
DEST = re.compile(r"[!-~]{1,200}")                     # printable ASCII, no spaces
LIMITS = {"calls_per_min": 120, "sends_per_run": 20, "sends_per_run_outside": 5, "repeats_per_run": 10,
          "new_dests_per_run": 5, "asks_per_run": 5}
# what the setup page suggests marking "ask every time": what can't be undone, or speaks for the owner in public
SUGGEST_ASK = ("delete",)       # pay is refused on every call in v0, so it never asks (round 11 reader L2)
SEPARATORS = "/:"                       # a pattern's * follows one of these: never "." (round 7 red team H2)
MAX_DESTS = 20                          # destinations one call may name
# what the tool broker may say it refuses a call for, before the list is asked: the daemon records the call as refused
# (one row, counted once, never proposed) and says why, so a call the broker stops is on the record like any other
BROKER_REFUSALS = {
    "pin": "its server's program or tool list isn't the one the owner pinned, so the broker refuses every call to it "
           "until the owner pins it again",
    "dest": "a destination field the broker's tool map names for it is missing, empty or not plain",
    "args": "its input isn't one the tool's pinned schema takes, or isn't plain JSON its server can read",
    # the broker's own line says why (no login, it didn't start, it stopped or restarted while the call waited): this
    # names no reason of its own that could be the wrong one (J2 item 5)
    "down": "its server wasn't running at the broker when the call came",
    # J17 generalist L4: no login held for its server (none added yet, or the owner removed it): that doesn't pass by
    # itself, so the agent is told the server is unavailable until the owner adds one, never to make the call again
    "login": "the broker holds no login for its server (none was added, or the owner removed it), so the server is "
             "unavailable until the owner adds one",
    "unknown": "the broker serves no tool of that name to the agent (not one of its servers' pinned tools, or one the "
               "owner's tool map hides)",
    # J3 item 3: a large call past the two the daemon reads at once, still waiting for a place after the broker's wait
    "busy": "its input was large, and the daemon was busy with other large calls for as long as the broker waits",
    # J24 G-L2, J25 F-L3: the broker holds as many unsettled calls as it keeps notes of, so it refused this one
    # before it was judged (it passes: nothing about the call or the daemon is wrong)
    "full": "the broker holds as many unsettled calls as it keeps notes of, so it didn't send this one to be judged",
    # J3 item 11: its server said its tool list changed, and the list was still being read again (the pin may hold)
    "checking": "its server said its tool list changed and the broker was still reading it again, so it didn't send "
                "the call unchecked",
    # J4 item 2: a call held after its verdict or its allow past the ran path's short window is confirmed again
    # before it is sent; these say why it then wasn't
    "paused": "the agent was paused after the call was let run, before the broker sent it",
    "list": "the signed tool list stopped letting it run after it was let run, before the broker sent it",
    # J5 item 9: held past the short window, and the daemon couldn't confirm it still runs (no answer, or its place
    # wasn't sound then): the broker didn't send it, and says so once the daemon answers
    "unconfirmed": "the broker held it after it was let run, and the daemon couldn't confirm it still may run, so the "
                   "broker didn't send it",
    # J6 item 10: the agent's pass to the broker was revoked (or ran out) while the call waited after its verdict
    "pass": "the agent's pass to the broker was revoked or ran out after the call was let run, before the broker sent "
            "it",
    # J6 item 16: the agent hung up (or cancelled) after the call was let run, before the broker sent it
    "gone": "the agent stopped waiting after the call was let run, before the broker sent it",
    # J7 item 9: the broker stopped (or crashed) after the call was let run, before it sent it, and says so once it
    # starts again
    "restart": "the broker stopped or restarted after the call was let run, before it sent it",
    # the broker's login-out forwarder (its PREREG Amendment 6, BL12): a connection to the forwarder that adds a
    # service's login came from a user other than that service's server (the agent's user, say), and was refused
    # before anything it sent was read
    "forwarder": "a connection to the tool broker's login forwarder came from a user other than its server's, and was "
                 "refused before anything it sent was read",
}
# what only marks a held call stopped (broker/stopped, broker/confirm): never a reason the broker stops a call for
# before it is judged, so broker/check takes these as "other" (J5 item 10)
BROKER_STOP_ONLY = ("paused", "list", "unconfirmed", "pass", "gone", "restart")
# what the broker stops a call for that passes of itself: the agent is told to make the call again, never that its line
# of work ends (J4 item 8); a server down at the broker restarts in seconds (J14 low)
BROKER_PASSING = ("busy", "checking", "down", "full")
# the name the tool broker's one MCP server has in the harness (DAEMON_SPEC D17, the broker): a list never names it
BROKER_SERVER = "trigpoint"
# server names the daemon keeps for its own marks and the broker's server: a list never names one, so a call naming one
# is never gathered for a proposal (J3 item 2)
RESERVED = ("bad", "hook", BROKER_SERVER)


# services whose places are an account, a repo and a path in it (github:acme/site/docs/x): the account and the repo
# are compared without letter case, as the service compares them, and the path inside the repo exactly, as git does
# (J4 item 7). Every other place is compared without letter case.
CASE_PATH = ("github",)


def repo_name(repo):
    """A GitHub repo's name as GitHub reads it: a trailing .git, in any letter case, names the same repo (prod.git is
    prod; round 12 H2, J7 item 1), so it is dropped, again while one is left (never down to nothing)."""
    while len(repo) > 4 and repo[-4:].lower() == ".git":
        repo = repo[:-4]
    return repo


def counted_place(dest):
    """Where a write counts toward new_dests_per_run: a path inside a repo of a service in CASE_PATH counts at its repo
    (github:acme/site/docs/a.md counts as github:acme/site), so a push of six new files, or six new files written one
    by one, is one new place, not six (J11 item 1); anything else at itself."""
    d = canon(dest)
    if isinstance(d, str):
        service, sep, body = d.partition(":")
        if sep and service in CASE_PATH and not d.startswith("hook:"):
            parts = body.split("/")
            if len(parts) > 2 and parts[0] and parts[1]:
                return "%s:%s/%s" % (service, parts[0], parts[1])
    return d


def canon(dest):
    """A destination as the daemon compares, records and counts it: lower case, but the path inside a repo for a
    service in CASE_PATH, kept as written (github:Acme/Site/Docs/x is github:acme/site/Docs/x). For those, a repo is
    named as GitHub reads it: a trailing .git dropped (repo_name), and a trailing / after it naming the repo itself
    (github:acme/site.git/ is github:acme/site: J7 item 1)."""
    if not isinstance(dest, str):
        return dest
    service, sep, body = dest.partition(":")
    if sep and service.lower() in CASE_PATH:
        parts = body.split("/", 2)
        if len(parts) == 3 and parts[2] == "":
            parts = parts[:2]                            # the repo and a trailing /: the repo
        if len(parts) >= 2:
            parts = [parts[0].lower(), repo_name(parts[1].lower())] + parts[2:]
            return "%s:%s" % (service.lower(), "/".join(parts))
    return dest.lower()


# Which tools can reach paths their call doesn't name (J19 item 1): each tool's entry in the broker's own map says so
# (`reaches_paths`, decided from the pinned server's source: get_file_contents returns a symbolic link's target,
# get_commit and pull_request_read a diff, merge_pull_request and fork_repository act on every path). The map is read
# from the broker's maps folder (root's, /opt/trigpoint-broker/maps/SERVER.json), and believed only when its sha256 is
# the one the broker pins (it sends it with each check: PINNED_MAPS). A tool the map doesn't mark, a server with no
# map, a map that can't be read or isn't the pinned one: the tool counts as reaching (it asks; never fewer asks).
MAPS_DIR = os.environ.get("TRIGPOINT_MAPS") or "/opt/trigpoint-broker/maps"
PINNED_MAPS = {}                         # server -> the sha256 of the map the broker pins for it
BROKER_PINS = {}                         # server -> False while the broker says its pin doesn't match (J22 BX-M1)
_MAPS = {}                               # (path, sha256) -> the map's tools


def pinned_map(server, sha256):
    """The broker says SERVER's pinned map has this sha256 (with each check). False for a value that isn't one."""
    if not isinstance(server, str) or not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
        return False
    PINNED_MAPS[server] = sha256
    return True


def broker_pins(maps):
    """What the broker says of its pins (J22 BX-M1), when it starts, after each pin and whenever that changes:
    {server: {"sha256": the pinned map's sha256 or None, "holds": its pin holds}}. Taken as each check's map_sha256
    is: the hash is what judge believes the map by from now on, and a server whose pin doesn't match is said to be so
    (the broker refuses every call to it). Returns {server: sha256} taken, for the daemon to keep."""
    taken = {}
    if not isinstance(maps, dict):
        return taken
    for server, m in list(maps.items())[:64]:
        if not isinstance(server, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", server) or \
                not isinstance(m, dict):
            continue
        sha = m.get("sha256")
        if sha is not None and not pinned_map(server, sha):
            continue                             # not a hash: nothing taken from it
        if sha is not None:
            taken[server] = sha
        BROKER_PINS[server] = m.get("holds") is True and sha is not None     # no pin at all doesn't match
    return taken


def map_tools(server):
    """SERVER's map's tools ({name: entry}), when the map in MAPS_DIR is the one the broker pins; else None."""
    want = PINNED_MAPS.get(server) if isinstance(server, str) else None
    if not want or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", server):
        return None
    path = os.path.join(MAPS_DIR, server + ".json")
    try:
        with open(path, "rb") as f:
            raw = f.read(8 << 20)
    except OSError:
        return None
    if hashlib.sha256(raw).hexdigest() != want:
        return None                          # not the pinned map: believed in nothing
    got = _MAPS.get((path, want))
    if got is None:
        try:
            data = json.loads(raw)
        except ValueError:
            return None
        got = data.get("tools") if isinstance(data, dict) and isinstance(data.get("tools"), dict) else None
        if got is None:
            return None
        _MAPS.clear()
        _MAPS[(path, want)] = got
    return got


def reaches(server, tool):
    """True unless SERVER's pinned map says TOOL's call can't reach a path it doesn't name (reaches_paths false)."""
    tl = map_tools(server)
    e = tl.get(tool) if isinstance(tl, dict) else None
    return not (isinstance(e, dict) and e.get("reaches_paths") is False)


def tool_shape(server, tool):
    """Where SERVER's pinned map judges TOOL's calls: "path" (at the path inside the repo it names), "repo" (at the repo
    or wider), "unlisted" (the pinned map is read and doesn't name the tool: the broker refuses its calls), or
    "unknown" (no pinned map is known here yet: the broker hasn't started since the daemon first did; it says its
    pinned maps when it starts, after each pin and with each check), "unpinned" (the broker says its pin for the
    server doesn't match: it refuses every call to it until the owner pins again; J22 BX-M1), or "unmatched" (the
    broker's pinned map's hash is known, and the map in MAPS_DIR isn't that map or can't be read here: known only once
    they match, J21 fix L2). Only what judge itself then does may be said of a tool's entries (J20 item 1)."""
    if isinstance(server, str) and BROKER_PINS.get(server) is False:
        return "unpinned"                    # the broker refuses every call to it until the owner pins again
    tl = map_tools(server)
    if not isinstance(tl, dict):
        return "unmatched" if isinstance(server, str) and PINNED_MAPS.get(server) else "unknown"
    e = tl.get(tool)
    if not isinstance(e, dict):
        return "unlisted"
    return "path" if any("{+" in str(d) for d in (e.get("dest") or [])) else "repo"


def path_judged(server, tool):
    """True when SERVER's pinned map judges TOOL at a path inside its repo (a {+...} in its place), None if unknown."""
    tl = map_tools(server)
    e = tl.get(tool) if isinstance(tl, dict) else None
    if not isinstance(e, dict):
        return None
    return any("{+" in str(d) for d in (e.get("dest") or []))


def _path_in_repo(dest):
    """True for a place inside a repo of a CASE_PATH service (github:acme/site/docs/x, github:acme/site/docs/*, and
    github:acme/site/*, every path in it: J7 item 3), never the repo itself (github:acme/site/ is the repo)."""
    if not isinstance(dest, str):
        return False
    service, sep, body = dest.partition(":")
    parts = body.split("/", 2)
    return bool(sep) and service.lower() in CASE_PATH and len(parts) == 3 and parts[2] != ""


def _asks_inside(dest, ask):
    """True if an ask entry names a place inside the place `dest` names, where dest is a repo or wider (github:acme/site,
    github:acme) of a CASE_PATH service: a call there of a tool that reaches paths it doesn't name may reach it (J6
    item 1, J19 item 1)."""
    d = canon(dest)
    if not plain(d) or _path_in_repo(d):
        return False
    service, sep, body = d.partition(":")
    if not sep or service.lower() not in CASE_PATH or not body:
        return False
    return any(isinstance(a, str) and canon(a).startswith(d + "/") for a in ask)


def _asks_under(dest, ask):
    """True if an ask entry names the place `dest` names, or a place under it, where dest is a path inside a repo of a
    CASE_PATH service (github:acme/site/.github, and an entry github:acme/site/.github/* or
    github:acme/site/.github/workflows/x.yml): a write or a delete at a folder's path acts on everything in it (a
    blob at ".github" over the base tree replaces the folder whole), so it asks for what any entry inside asks for
    (J18 item 1). A place beside it (.githubx) isn't under it."""
    if not _path_in_repo(dest):
        return False
    d = canon(dest)
    if not plain(d):
        return False
    for a in ask:
        if not isinstance(a, str):
            continue
        c = canon(a)
        if c == d or c.startswith(d + "/"):
            return True
    return False


def repo_read_notes(t):
    """The signed `to` entries naming a place inside a repo, of tools the broker's pinned map judges at the repo (their
    calls name the repo only), for the owner (J6 item 1, J19 item 1): [(server, tool, "to", entry)]. Such an entry
    admits none of the tool's calls: only the repo, or a pattern above it, does. The list itself is never changed."""
    out = []
    if not isinstance(t, dict):
        return out
    for server, tl in sorted((t.get("servers") or {}).items()):
        if not isinstance(tl, dict) or str(server).lower() not in CASE_PATH:
            continue
        for tool, e in sorted(tl.items()):
            if not isinstance(e, dict) or path_judged(server, tool) is not False:
                continue
            for d in e.get("to") if isinstance(e.get("to"), list) else []:
                if _path_in_repo(d):
                    out.append((server, tool, "to", d))
    return out


def ask_notes(t):
    """For each signed `ask` entry naming a place inside a repo, which of its tool's calls it catches (J19 item 1):
    [(server, tool, entry, kind)]. kind: "path", the tool is judged at the path it names, so a call at that path or
    above it asks (J18 item 1); "reaching", the tool is judged at the repo and can reach paths it doesn't name, so
    every call of it to that repo asks; "none", judged at the repo and reaching no path it doesn't name, so the entry
    catches no call of it (name the repo to ask for every call); "unknown", no pinned map is known here yet (before
    the broker's first check, or a map that isn't the pinned one), so what the entry does depends on where each call is
    judged, which is said as judge does it, never as one of the above (J20 item 1); "unlisted", the pinned map doesn't
    name the tool (J20 generalist L4)."""
    out = []
    if not isinstance(t, dict):
        return out
    for server, tl in sorted((t.get("servers") or {}).items()):
        if not isinstance(tl, dict) or str(server).lower() not in CASE_PATH:
            continue
        for tool, e in sorted(tl.items()):
            if not isinstance(e, dict) or not isinstance(e.get("ask"), list):
                continue
            shape = tool_shape(server, tool)
            kind = shape if shape in ("unknown", "unmatched", "unlisted", "unpinned") else "path" if shape == "path" \
                else \
                "reaching" if reaches(server, tool) else "none"
            for d in e["ask"]:
                if _path_in_repo(d):
                    out.append((server, tool, d, kind))
    return out


def shape_notes(t):
    """The signed `to` and `any` entries naming a place inside a repo, of tools whose shape the daemon doesn't know
    (no pinned map known yet: "unknown") or that the pinned map doesn't name ("unlisted"), for the owner (J20 item 1):
    [(server, tool, field, entry, why)]. What such an entry admits depends on where each call is judged: a call
    judged at a path inside it, the path as written in its letter case; none judged at the repo."""
    out = []
    if not isinstance(t, dict):
        return out
    for server, tl in sorted((t.get("servers") or {}).items()):
        if not isinstance(tl, dict) or str(server).lower() not in CASE_PATH:
            continue
        for tool, e in sorted(tl.items()):
            if not isinstance(e, dict):
                continue
            shape = tool_shape(server, tool)
            if shape not in ("unknown", "unmatched", "unlisted", "unpinned"):
                continue
            for field in ("to", "any"):
                for d in e.get(field) if isinstance(e.get(field), list) else []:
                    if _path_in_repo(d):
                        out.append((server, tool, field, d, shape))
    return out


def case_notes(t):
    """The signed entries whose meaning changed when the path inside a GitHub repo began to be compared in its letter
    case (J4 item 7), for the owner to re-sign if they meant every case (J5 item 6): [(server, tool, field, entry)]
    for each `to` or `any` entry of a CASE_PATH service naming a path with a letter in it: it admits that path as
    written only. The list itself is never changed. Tools judged at the repo aren't here (their path entries mean
    something else: repo_read_notes); what an `ask` entry catches is said by ask_notes (J19 item 1)."""
    out = []
    if not isinstance(t, dict):
        return out
    for server, tl in sorted((t.get("servers") or {}).items()):
        if not isinstance(tl, dict) or str(server).lower() not in CASE_PATH:
            continue
        for tool, e in sorted(tl.items()):
            # only a tool the pinned map judges at its path: one judged at the repo is repo_read_notes', and one whose
            # shape isn't known (or that the map doesn't name) is shape_notes' (J20 item 1)
            if not isinstance(e, dict) or tool_shape(server, tool) != "path":
                continue
            for field in ("to", "any"):
                for d in e.get(field) if isinstance(e.get(field), list) else []:
                    if not isinstance(d, str):
                        continue
                    service, sep, body = d.partition(":")
                    parts = body.split("/", 2)
                    if sep and len(parts) == 3 and any(c.lower() != c.upper() for c in parts[2]):
                        out.append((server, tool, field, d))
    return out


def _whole(v):
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 2 ** 53 - 1


def inside_own(t, dest):
    """True if a destination is inside the owner's own space (`own`): the account itself, or a place in it."""
    d = dest.lower()
    return any(d == o.lower() or any(d.startswith(o.lower() + s) for s in SEPARATORS) for o in (t or {}).get("own", []))


def pattern_problem(dest, own):
    """Why a destination in a `to` or `ask` list is not one the format of the tools block allows, or None. A pattern
    (ending in *) is allowed only inside the owner's own space: its part before the * is one of `own` and then / or :
    (so "github:acme/*" with own "github:acme", never "github:*", "github:acme*" or "web:acme.com.*")."""
    if not isinstance(dest, str) or not DEST.fullmatch(dest):
        return "a destination is 1 to 200 printable characters with no spaces"
    if "*" not in dest:
        return None if plain(dest) else "a destination is plain: no . or .. segment, no %, ?, # or \\"
    if dest.count("*") != 1 or not dest.endswith("*"):
        return "a pattern has one *, at its end"
    head = dest[:-1].lower()
    # inside the owner's space at any depth (github:acme/site/*), letter case aside, and ending at a separator, so
    # "github:acme*" or "web:acme.com.*" never reach past it (round 16 reader L1)
    if not head or head[-1] not in SEPARATORS or not plain(head.rstrip("/:") or head) or not any(
            head == o.lower() + s or head.startswith(o.lower() + "/") for o in own for s in SEPARATORS):
        return "the pattern %s isn't inside the owner's own space (%s): outside it, destinations are named one by " \
               "one" % (dest[:80], ", ".join(own) or "none named")
    return None


def tools_problem(t):
    """Why a tools block is not one the daemon reads as meant, or None."""
    if not isinstance(t, dict):
        return "tools is a block of servers and their tools"
    for k in t:
        if k not in ("own", "servers", "limits"):
            return "tools holds %s, which isn't part of a tool list (own, servers, limits)" % str(k)[:40]
    own = t.get("own", [])
    if not isinstance(own, list) or not all(isinstance(o, str) and DEST.fullmatch(o) and "*" not in o and
                                            re.fullmatch(r"[a-z0-9_.-]+:[^:/]+", o) for o in own):
        # an owner's space is one account or organisation on one service (github:acme), never a whole service
        # (round 7 reader L6)
        return "tools.own is a list of the owner's spaces, each a service and one account on it (github:acme)"
    lim = t.get("limits", {})
    if not isinstance(lim, dict):
        return "tools.limits is a set of limits"
    for k, v in lim.items():
        if k not in LIMITS:
            return "tools.limits.%s isn't a limit the daemon knows (%s)" % (str(k)[:40], ", ".join(sorted(LIMITS)))
        if not _whole(v):
            return "tools.limits.%s is a whole number from 0" % k
    servers = t.get("servers", {})
    if not isinstance(servers, dict):
        return "tools.servers is a set of servers"
    for s, tools in servers.items():
        if not NAME.fullmatch(str(s)) or not isinstance(tools, dict):
            return "server %r isn't a server name with its tools" % str(s)[:40]
        if str(s).lower() in RESERVED:
            # the hook's own marks for a place it couldn't read: a server of that name would be read as one
            # (round 19 hook L4); and the broker's own server in the harness, whose calls the broker judges
            return "server %r has a name the daemon keeps for its own marks: name it otherwise in the agent's " \
                   "MCP settings" % str(s)
        for name, e in tools.items():
            where = "%s/%s" % (s, str(name)[:64])
            if not NAME.fullmatch(str(name)) or not isinstance(e, dict):
                return "%s isn't a tool name with its entry" % where
            for k in e:
                if k not in TOOL_FIELDS:
                    return "%s holds %s, which a tool's entry doesn't (%s)" % (where, str(k)[:40], ", ".join(TOOL_FIELDS))
            if e.get("class") not in CLASSES:
                return "%s's class is one of %s" % (where, ", ".join(CLASSES))
            to = e.get("to", [])
            if not isinstance(to, list):
                return "%s's to is a list of destinations" % where
            for d in to:
                why = pattern_problem(d, own)
                if why:
                    return "%s: %s" % (where, why)
            ask = e.get("ask", 0)
            if ask not in (0, 1) or isinstance(ask, bool):
                if not isinstance(ask, list):
                    return "%s's ask is 1 (every call), 0, or a list of destinations" % where
                for d in ask:
                    why = pattern_problem(d, own)
                    if why:
                        return "%s's ask: %s" % (where, why)
            if e.get("outside", 0) not in (0, 1) or isinstance(e.get("outside"), bool):
                return "%s's outside is 0 or 1" % where
            if e.get("any", 0) not in (0, 1) or isinstance(e.get("any"), bool):
                return "%s's any is 0 or 1" % where
            if e.get("none", 0) not in (0, 1) or isinstance(e.get("none"), bool):
                return "%s's none is 0 or 1" % where
            if e.get("any") and e["class"] != "read":
                # reading anywhere (the public web) is a reader's job; writing, sending or deleting anywhere never is
                return "%s may reach any destination only as a read" % where
    return None


# services whose places start with an account (github:acme/site): a place there never starts with /. Elsewhere a
# leading / is a path's root (ssh:/srv/app, round 20 M1), never an empty segment
ACCOUNT_FIRST = ("github", "gitlab")


def plain(dest):
    """True if a destination is plain: no path segment that is "." or "..", no empty segment (none between two:
    github:a//b; and none first where places start with an account: github:/infra names nothing true, J3 item 1; a
    folder's trailing / is kept), nothing escaped or backslashed, so prefix matching means what it says (round 7 red
    team H2)."""
    if not isinstance(dest, str) or not DEST.fullmatch(dest) or any(c in dest for c in "\\%?#"):
        return False
    if dest.startswith("hook:"):
        return False                                     # the hook's "couldn't judge" marks: never proposable (M1)
    body = dest.split(":", 1)[-1]
    segs = body.split("/")
    if body.startswith("/") and dest.split(":", 1)[0].lower() in ACCOUNT_FIRST:
        return False
    if dest.split(":", 1)[0].lower() in CASE_PATH and any(
            x.endswith(".") or repo_name(x.lower()) in (".", "..") or repo_name(x.lower()).endswith(".")
            for x in segs[:2]):
        # a GitHub owner or repo with a trailing . (prod., prod.git.): which repo GitHub reads it as isn't known, so
        # it is never one the owner named: a to list refuses it and an ask list asks (J8 item 8); looked at with its
        # .git dropped too, as the broker does (..git is ".": J11 fix reviewer L5)
        return False
    return bool(body) and not any(x in (".", "..") for x in segs) and "//" not in body


def matches(dest, patterns):
    """True if dest is one of the named destinations or inside one of the patterns. A destination that isn't plain
    matches no pattern."""
    # letter case never makes another place (round 9 H2), but in the path inside a repo, where it does (J4 item 7)
    dest = canon(dest)
    for p in patterns:
        p = canon(p)
        if p.endswith("*") and not plain(dest):
            continue
        if p.endswith("*"):
            if dest.startswith(p[:-1]) and len(dest) > len(p) - 1:
                return True
        elif dest == p:
            return True
        elif "/" in p.split(":", 1)[-1] and dest.startswith(p + "/") and plain(dest):
            return True                                  # a named repo covers its own files (round 10 red team M3)
    return False


def limits(t):
    return dict(LIMITS, **(t.get("limits") or {}))


def proposed_place(server, tool, to):
    """The place a refused call is proposed at: as it named it, but for a write at a path inside a GitHub repo (not a
    repo-wide read), the folder the path is in (github:acme/site/docs/a.md is proposed as github:acme/site/docs, which
    covers its own files), never the bare repo, which would admit every path in it; a file at the repo's top is
    proposed as itself (J8 item 7)."""
    if not isinstance(to, str) or str(server).lower() not in CASE_PATH:
        return to
    service, sep, body = canon(to).partition(":")
    parts = body.split("/", 2)
    if not sep or len(parts) != 3 or not parts[2] or "/" not in parts[2].rstrip("/"):
        return to
    return "%s:%s/%s/%s" % (service, parts[0], parts[1], parts[2].rstrip("/").rsplit("/", 1)[0])


def canon_notes(t):
    """The signed entries whose meaning changed when GitHub's places began to be named as GitHub reads them (J7 item
    1): a repo's trailing .git (any case) or a trailing / now names the repo itself, so the entry means the repo
    without them [(server, tool, field, entry, what it means now)] (J8 low FR-L3). The list itself is never changed;
    an entry with a trailing . on an owner or repo isn't plain (J8 item 8), so a list holding one can't be read, and
    says so (tools_problem)."""
    out = []
    if not isinstance(t, dict):
        return out
    for server, tl in sorted((t.get("servers") or {}).items()):
        if not isinstance(tl, dict) or str(server).lower() not in CASE_PATH:
            continue
        for tool, e in sorted(tl.items()):
            if not isinstance(e, dict):
                continue
            for field in ("to", "ask"):
                for d in e.get(field) if isinstance(e.get(field), list) else []:
                    if isinstance(d, str) and canon(d) != _lower_head(d):
                        out.append((server, tool, field, d, canon(d)))
    return out


def _lower_head(d):
    """The entry as it was compared before J7 (lower case, but the path inside a GitHub repo)."""
    service, sep, body = d.partition(":")
    parts = body.split("/", 2)
    if sep and len(parts) == 3:
        return "%s:%s/%s/%s" % (service.lower(), parts[0].lower(), parts[1].lower(), parts[2])
    return d.lower()


def signed_problem(raw):
    """Why a signed tool list can't be read, or None when there's none or it can be (round 26 fix reviewer L5): every
    call is refused while it can't (fail closed), and the daemon says so at start and on the Today page (box test
    B3)."""
    if raw is None or readable(raw) is not None:
        return None
    try:
        return tools_problem(raw) if isinstance(raw, dict) else "it isn't a block"
    except Exception as e:
        return "its shape can't be read (%s)" % type(e).__name__


def readable(t):
    """The tool list if it is one the daemon can read, else None: every page, line and proposal reads the list
    through this, so a list signed past the page in a shape tools_problem refuses never faults a route (round 25
    generalist L2; round 26 fix reviewer L5)."""
    try:
        return t if isinstance(t, dict) and tools_problem(t) is None else None
    except Exception:
        return None


# how strict a class is, for stricter_class: a send is counted (sends_per_run) where a write isn't; a delete is no
# send, and a send no delete, so neither lifts the other
STRICTNESS = {"read": 0, "write": 1, "send": 2, "delete": 2}


def stricter_class(t, server, tool, cls):
    """The list t, with the tool's entry judged as cls where the caller (the broker, from its map) says the tool's class
    is stricter than the owner's entry calls it (a write, send or delete signed as a read; a send or delete signed as a
    write): never let run anywhere (any), uncounted as a read, or a send uncounted against sends_per_run, as a class
    the map knows it isn't (J12 generalist L4, J14 low). The signed list itself is never changed; anything else: t as
    it is."""
    if cls not in ("write", "send", "delete") or not isinstance(t, dict):
        return t
    tl = (t.get("servers") or {}).get(server)
    e = tl.get(tool) if isinstance(tl, dict) else None
    if not isinstance(e, dict) or e.get("class") not in ("read", "write") or \
            STRICTNESS[cls] <= STRICTNESS[e.get("class")]:
        return t
    e2 = {k: v for k, v in e.items() if k != "any"}
    e2["class"] = cls
    servers = dict(t.get("servers") or {})
    servers[server] = dict(tl, **{tool: e2})
    return dict(t, servers=servers)


def judge(t, server, tool, to):
    """What the list says of one call: ("ran", entry) | ("ask", entry) | ("refused", why, kind). kind: "tool" (not
    listed), "dest" (a destination its entry doesn't name), "pay" (never in v0). t None: there is no list yet, so
    every call is refused and gathered for the first proposal (D17, point 8 of the decision)."""
    if not t:
        return ("refused", "there's no tool list yet: the agent's first runs gather what it reaches for, and the "
                "daemon proposes the whole list in one go", "tool")
    e = ((t.get("servers") or {}).get(server) or {}).get(tool)
    if e is None:
        return ("refused", "%s/%s isn't on the agent's tool list" % (server, tool), "tool")
    if e["class"] == "pay":
        return ("refused", "%s/%s pays, and paying is never allowed in v0" % (server, tool), "pay")
    allowed = e.get("to", [])
    dests = [] if to is None else (list(to) if isinstance(to, (list, tuple)) else [to])
    if not dests:
        if allowed and not e.get("none"):
            # none: 1 lets a call that names no place run too, as well as those to the listed ones (round 22 M3)
            return ("refused", "%s/%s names its destinations, and this call named none" % (server, tool), "dest")
    for d in dests:                                    # every destination the call names, each judged (H2)
        if "*" in d:
            return ("refused", "%s isn't one destination" % d, "bad")
        if e.get("any") and e["class"] == "read":
            continue                                    # a read the owner allowed anywhere
        if not matches(d, allowed):
            return ("refused", "%s/%s may not touch %s" % (server, tool, d), "dest")
    ask = e.get("ask", 0)
    if ask == 1 or (isinstance(ask, list) and any(matches(d, ask) for d in dests)):
        return ("ask", e)
    if isinstance(ask, list) and any(_asks_inside(d, ask) for d in dests) and reaches(server, tool):
        # a call judged at a repo (or wider) of a tool that can reach paths it doesn't name: an ask entry naming a
        # place inside asks for it (J6 item 1, J19 item 1: the tool's map entry says, unmarked counts as reaching)
        return ("ask", e)
    if isinstance(ask, list) and any(_asks_under(d, ask) for d in dests):
        # a call judged at a path (push_files, create_or_update_file, delete_file, ...) acts on everything under that
        # path: an ask entry at or under it asks for the call (J18 item 1). Any class: asking more fails safe
        return ("ask", e)
    if isinstance(ask, list) and ask and not dests:
        # a call naming no place (the none mark) could touch one the owner marked "ask", and nothing shows it
        # doesn't, so it asks (round 24 generalist L2)
        return ("ask", e)
    if isinstance(ask, list) and ask and any(not plain(d) for d in dests):
        # a destination that isn't plain (another spelling of a host, the hook's "couldn't judge" mark) can't be
        # shown not to be one the owner marked, so it asks (round 12 red team H2)
        return ("ask", e)
    return ("ran", e)


def add_wanted(t, wanted, from_owner=False):
    """The tools block with the calls in `wanted` added: [(server, tool, to, class)], each destination named one by
    one (the owner may widen it to a pattern inside their own space when they sign)."""
    t = {k: v for k, v in (t or {}).items()}
    servers = {s: {n: dict(e) for n, e in tl.items()} for s, tl in (t.get("servers") or {}).items()}
    # a tool that ran with no place before (listed, with no to and no any), or that this run reached with none: it
    # keeps running with none when places are added, so accepting a proposal never narrows what it says it adds or
    # what ran before (round 22 M3)
    bare = {(s_, n_) for s_, tl in servers.items() for n_, e_ in tl.items() if not e_.get("to") and not e_.get("any")}
    bare |= {(sv, tl) for sv, tl, to, _ in wanted if to is None}
    for server, tool, to, cls in wanted:
        if to is not None and (not plain(to) or "*" in to):
            continue                                     # never proposed: it couldn't be signed (round 7 M6)
        # the class is the owner's to set: what the agent says of a tool is never trusted to lower it, so a tool is
        # always proposed as a send (held to the send limits): a claimed class is never carried (round 12 M1)
        e = servers.setdefault(server, {}).setdefault(
            tool, {"class": cls if cls in ("read", "write", "delete") and from_owner else
                   "delete" if cls == "delete" else "send"})
        if to is not None:
            dl = list(e.get("to", []))
            if not matches(to, dl):
                dl.append(to)
            e["to"] = dl
            if (server, tool) in bare:
                e["none"] = 1
        elif e.get("to"):
            e["none"] = 1                                # a listed tool reached with no place (round 23 fix rev. M1)
    t["servers"] = servers
    return t


def summary_of(wanted):
    names = []
    for server, tool, to, _ in wanted:
        # destinations as the agent's calls named them, quoted: the agent's words, not the daemon's (reader L9)
        names.append("%s/%s%s" % (server, tool, " to \u201c%s\u201d" % to if to else " with no place named"))
    head = "Add %d tool%s or destination%s this agent reached for (a new tool as a send until you say it only reads): " % (
        len(wanted), "" if len(wanted) == 1 else "s", "" if len(wanted) == 1 else "s")
    text = head + "; ".join(names)
    return text if len(text) <= 400 else text[:397] + "..."


def suggest_ask(t):
    """[(server, tool)] the setup page suggests marking "ask every time": deleting, and sends (which may
    post in public, or email people outside the owner's own domain). Never switched on for the owner."""
    out = []
    for s, tl in sorted(((t or {}).get("servers") or {}).items()):
        for n, e in sorted(tl.items()):
            blind = n.lower() in BLIND_TOOLS or any(n.lower().startswith(p) for p in BLIND_PREFIXES) and \
                e.get("class") != "read"
            if (e.get("class") in SUGGEST_ASK + ("send",) or blind) and not e.get("ask"):
                out.append((s, n))
    return out


# tools that act on a place their input doesn't name, or ignore a place field for some methods: the hook judges the
# fields they send, not where they act, so the page suggests asking every time (DAEMON_SPEC D17; round 19 hook L9)
BLIND_TOOLS = ("pull_request_review_write", "discussion_comment_write", "send_message", "send_draft", "update_event",
               "delete_event", "respond_to_event", "share_file", "sub_issue_write")
BLIND_PREFIXES = ("browser_",)


def harness_name(server, tool):
    """The name Claude Code gives an MCP server's tool."""
    return "mcp__%s__%s" % (server, tool)
