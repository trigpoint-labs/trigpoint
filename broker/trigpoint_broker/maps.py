# SPDX-License-Identifier: Apache-2.0
"""Per-server tool maps: which of a tool's own input fields name the places it acts on. Shipped as data, pinned by
hash (the pin of each upstream holds its map's SHA-256).

    {"server": "github", "hosts": ["api.github.com"],
     "tools": {"issue_read":        {"class": "read",  "dest": ["github:{owner}/{repo}"], "outside": 1},
               "get_file_contents": {"class": "read",  "dest": ["github:{owner}/{repo}/{+path?}"], "outside": 1},
               "push_files":        {"class": "write", "dest": ["github:{owner}/{repo}",
                                                                "github:{owner}/{repo}/{+files[].path}"]},
               "search_issues":     {"class": "read",  "dest": [], "outside": 1},
               "x_debug":           {"hide": 1},
               "pull_request_review_write": {"class": "write", "dest": ["github:{owner}/{repo}"],
                                             "unnamed": {"unless": {"method": ["create", "submit_pending"]},
                                                         "why": "resolve_thread acts by threadId alone"}},
               "create_repository": {"class": "write", "dest": ["github:{organization|@account}/{name}"]}}}

A destination is a template: text, and {field} for one of the tool's input fields, as the daemon names places
(server:value, compared without letter case, but for the path inside a GitHub repo, compared exactly: J4 item 7).
{field} is one path segment (no /); {+field} a path (segments split by /, none empty, . or ..); a ? after the name makes
it optional: when the call leaves it out, it and the separator before it are dropped, and a template left with nothing
after its server is dropped, as is one whose every field is optional and left out (github:enterprise:{enterprise?} names
nothing when there's no enterprise). A field may be nested (a.b) or in a list (files[].path: one destination for each
element). A value is plain when it is a string (or a whole number) of printable ASCII with no spaces, none of \\ % ? # *
and not empty. A required field that is missing, empty or not plain refuses the call (BL3). `dest: []` says the tool
names no place. A tool the map doesn't name is hidden where the map says `unmapped: hide` (below), else counts as a
write that names no place. `hide`: the agent never sees the tool. `outside`: what it returns is outside content (for the
owner's list: the daemon's own `outside` mark decides). `note`: a line for the owner, shown when they pin and in
`status`.

`pay_if` ({field: "login" or "mention"}): a call that names Copilot in one of these fields starts work GitHub bills, so
its class is pay (refused on every call in v0, never proposed: J5 item 3). "login": a login in the field (a list's
items, or any string under it) names Copilot, in any letter case, with or without @, app/ or [bot] (every login holding
"copilot": copilot-pull-request-reviewer[bot] as a reviewer starts a billed review, Copilot or copilot-swe-agent as an
assignee starts the coding agent). "mention": the text mentions @copilot (HTML entities read as GitHub's page reads
them), which asks Copilot's coding agent to work on a pull request.

`plain` ([fields]): fields that name no place of their own but must be plain paths when given, as a {+field} must (a
read judged at its repo, whose path can't climb out of it: J4 item 1).

`known` ([field paths]): the tool's other input fields, at any depth (files[].content), audited as naming no place (for
GitHub's, from the server's code at the commit the map's `source` names: tools/make_github_map.py). A served tool whose
schema has a field the map neither judges nor lists as known isn't pinned, and a pin with one doesn't match
(`unjudged`): a server upgraded with a new field that names another place, at the top or inside another field, is
never served with that field unjudged (J6 item 5). A served tool the map doesn't name has every field unjudged.

`unnamed`: the call acts on a place it doesn't name (an ID, a node, the login's own account): GitHub's server ignores
owner/repo for some methods. With `unless` ({field: [values]}), only a call whose field is one of those values (a
string, letter case aside) names its place; any other value, or none, doesn't. Without `unless`, no call of the tool
does. Such a call is judged as naming a place that isn't plain (UNNAMED, the daemon's "couldn't judge" mark: refused,
never proposed), never as the fields the server ignores; with `keep` 1 its mapped destinations are judged too (the
call acts there as well as somewhere unnamed). With `when_set` ([fields]) in place of `unless`, only a call that gives
one of those fields as anything but false or null doesn't name where it acts (GitHub's create_or_update_file with
allow_symlink_write retargets a link, so what the link reaches is no longer the path it names: J4 item 1). `why` says
so to the owner and the agent.

{field|@account}: the field, or when the call leaves it out (or empty), the login's own account as the owner names it
in the broker's config (`account`); with neither, the call is refused: it would act in an account it doesn't name.
{field|other}: the field, or when the call leaves it out (or empty), the field `other`, as the server fills it (GitHub's
issue_dependency_write: related_owner is owner when left out); {field|=text}: the field, or this fixed text (GitHub's
list_discussions: repo is .github when left out).

Optional fields given only in part (J3 item 1): a template whose optional fields the call gives some of and leaves
others out, or that leaves one out with a field after it given, says nothing true of where the server acts (it may
fill the rest from elsewhere, or ignore what is given). Such a call is judged as UNNAMED, unless the entry's
`partial` says what the server does: "none" (it ignores what is given, as GitHub's notification tools ignore an
owner without a repo: that template names no place) or "refuse" (it takes them only together: the broker refuses the
call, `dest`). `dest_if` ({field: {value: [templates]}}): when the call's field is one of those values (a string,
letter case aside), its templates are used in place of `dest` (GitHub's ui_get with method issue_types reads the
owner's organization, whatever repo says).

A map may say `"unmapped": "hide"`: a tool it doesn't name is hidden from the agent (and refused as unknown), never
judged as a write naming no place; GitHub's map says so. An entry with `hide` may keep its class and destinations
(audited, waiting to be served): they are checked like any entry's, and the tool stays hidden until `hide` is taken
out of it.
"""
import hashlib
import json
import re

CLASSES = ("read", "write", "send", "delete", "pay")    # pay: refused on every call in v0 (the daemon's D17)
TOOL_FIELDS = ("class", "dest", "outside", "hide", "note", "unnamed", "partial", "dest_if", "plain", "pay_if",
               "known", "reaches_paths")
PAY_KINDS = ("login", "mention")
FIELD_PATH = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\[\])?(?:\.[A-Za-z_][A-Za-z0-9_]*(?:\[\])?)*")
# a mention of Copilot as GitHub reads one: @copilot (or @Copilot, @app/copilot-swe-agent...)
COPILOT_MENTION = re.compile(r"@\s*(?:app/)?[A-Za-z0-9_-]*copilot", re.I)
PARTIAL = ("none", "refuse")
UNNAMED_FIELDS = ("unless", "when_set", "keep", "why")
# what a call that doesn't name where it acts is judged as: the daemon's own "couldn't judge" mark, which is never
# plain, so it matches no place the owner listed, can't be signed into a list, and is never proposed (DAEMON_SPEC D17)
UNNAMED = "hook:the-broker-cant-tell-where-this-call-acts"
SERVER = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
PLACEHOLDER = re.compile(r"\{(\+?)([A-Za-z_][A-Za-z0-9_]*(?:\[\])?(?:\.[A-Za-z_][A-Za-z0-9_]*(?:\[\])?)*)"
                         r"(\?|\|@account|\|[A-Za-z_][A-Za-z0-9_]*|\|=[A-Za-z0-9_.-]+)?\}")
BAD_CHARS = set("\\%?#*")
MAX_DEST = 200
MAX_EXPANDED = 20
# a repo counts as one place and each path in it as one: push_files, judged at its paths only, takes 20 files at most
# (J6 item 14, J8 item 7)
TOO_MANY = "the call names more than %d places (a repo counts as one, and each path in it as one: push_files takes " \
    "20 files at most)"


class MapError(Exception):
    """The map file isn't one the broker reads."""


class DestRefused(Exception):
    """A call whose mapped destination field is missing, empty or not plain."""


class Partial(Exception):
    """A template whose optional fields the call gives only in part (J3 item 1)."""

    def __init__(self, template, given, left):
        Exception.__init__(self, template)
        self.template, self.given, self.left = template, given, left


def _plain_value(v):
    if isinstance(v, bool) or not isinstance(v, (str, int)):
        return None
    v = str(v)
    if not v or any(not ("!" <= c <= "~") or c in BAD_CHARS for c in v):
        return None
    return v


def _segment(v):
    v = _plain_value(v)
    if v is not None and len(v) > 1 and v.endswith("/"):
        v = v[:-1]                                       # site/ is site, as GitHub's server reads it (J7 item 1)
    if v is None or "/" in v or v in (".", "..") or v.endswith("."):
        # a trailing . (prod., prod.., prod.git.): which repo GitHub reads it as isn't known, so it is never judged
        # as one (J8 item 8)
        return None
    core = repo_name(v)
    if core in (".", "..") or core.endswith("."):
        # looked at as the daemon reads it, its .git dropped (J10 low GEN-L2): ..git is the repo ".", ...git "..",
        # prod..git "prod.": none is plain
        return None
    return v


def _path(v):
    v = _plain_value(v)
    if v is None:
        return None
    v = v.lstrip("/")                                    # a leading / is the repo's root, as the hook reads it
    segs = v.split("/")
    if not v or any(s in ("", ".", "..") for s in segs):
        return None
    return v


def _get(obj, path):
    """The values at a field path: a list (several for a [] step), [] when it isn't there. Inside a list, an element
    that isn't an object, or lacks the field, is _NOTALIST: a call is never judged on the elements it names while
    skipping one it doesn't (J9 low GEN-L6)."""
    vals = [obj]
    in_list = False
    for step in path.split("."):
        many = step.endswith("[]")
        key = step[:-2] if many else step
        nxt = []
        for v in vals:
            if v is _NOTALIST:
                nxt.append(_NOTALIST)
                continue
            if not isinstance(v, dict) or key not in v:
                if in_list:
                    nxt.append(_NOTALIST)
                continue
            x = v[key]
            if many:
                if isinstance(x, list):
                    nxt.extend(x)
                else:
                    nxt.append(_NOTALIST)
            else:
                nxt.append(x)
        vals = nxt
        in_list = in_list or many
    return vals


_NOTALIST = object()


def _parse(template):
    """[(text_before, sign, field, optional)], tail. optional: True for ?, "account" for |@account, ("field", name)
    for |name, ("text", value) for |=value, else False."""
    parts, pos = [], 0
    for m in PLACEHOLDER.finditer(template):
        g = m.group(3)
        opt = True if g == "?" else "account" if g == "|@account" else ("text", g[2:]) if g and g.startswith("|=") \
            else ("field", g[1:]) if g else False
        parts.append((template[pos:m.start()], m.group(1), m.group(2), opt))
        pos = m.end()
    tail = template[pos:]
    if "{" in tail or "}" in tail or any("{" in p[0] or "}" in p[0] for p in parts):
        raise MapError("%s has a { or } that isn't a field" % template)
    return parts, tail


class ToolMap:
    def __init__(self, data, raw=None):
        problem = map_problem(data)
        if problem:
            raise MapError(problem)
        self.data = data
        self.server = data["server"]
        self.hosts = list(data.get("hosts") or [])
        self.tools = data["tools"]
        self.unmapped_hidden = data.get("unmapped") == "hide"
        self.sha256 = hashlib.sha256(raw if raw is not None else json.dumps(data, sort_keys=True).encode()).hexdigest()

    @classmethod
    def load(cls, path):
        with open(path, "rb") as f:
            raw = f.read(4 << 20)
        try:
            data = json.loads(raw)
        except ValueError as e:
            raise MapError("%s isn't JSON (%s)" % (path, e))
        return cls(data, raw)

    def entry(self, tool):
        return self.tools.get(tool)

    def reaches(self, tool):
        """False only where the tool's entry says its call can't reach a path it doesn't name (reaches_paths false,
        decided from the pinned server's source: J19 item 1); a tool the map doesn't mark counts as reaching."""
        e = self.tools.get(tool)
        return not (isinstance(e, dict) and e.get("reaches_paths") is False)

    def hidden(self, tool):
        """True for a tool the agent never sees: one its entry hides, or, in a map that hides what it doesn't name
        (`unmapped`: hide), one it doesn't name."""
        e = self.tools.get(tool)
        if e is None:
            return self.unmapped_hidden
        return bool(e.get("hide"))

    def klass(self, tool, args=None):
        """The tool's class; pay for a call that names Copilot where its entry's pay_if says (J5 item 3)."""
        e = self.tools.get(tool)
        if args is not None and self.pays(tool, args):
            return "pay"
        return (e or {}).get("class") or "write"         # unmapped: a write

    def pays(self, tool, args):
        """(field, kind) for the first pay_if field of this call that names Copilot, else None."""
        for field, kind in sorted(((self.tools.get(tool) or {}).get("pay_if") or {}).items()):
            for v in _get(args if isinstance(args, dict) else {}, field):
                if any(_names_copilot(x, kind) for x in _strings(v)):
                    return field, kind
        return None

    def why_pays(self, tool, args):
        """In words, why this call is judged pay by its pay_if; None when it isn't."""
        got = self.pays(tool, args)
        if got is None:
            return None
        field, kind = got
        if kind == "mention":
            return "%s mentions @copilot, which asks Copilot's coding agent to work, and GitHub bills that" % field
        return "%s names Copilot, which starts Copilot work GitHub bills (a review, or its coding agent)" % \
            field.replace("[]", "")

    def fields(self, tool):
        """The top-level input fields a tool's map names."""
        e = self.tools.get(tool) or {}
        out = set()
        templates = list(e.get("dest") or [])
        for f, by in (e.get("dest_if") or {}).items():
            out.add(f)
            for ts in by.values():
                templates.extend(ts)
        for t in templates:
            for _, _, field, opt in _parse(t)[0]:
                out.add(field.split(".")[0].replace("[]", ""))
                if isinstance(opt, tuple) and opt[0] == "field":
                    out.add(opt[1])
        out.update(((e.get("unnamed") or {}).get("unless") or {}).keys())
        out.update((e.get("unnamed") or {}).get("when_set") or [])
        out.update(e.get("plain") or [])
        out.update(f.split(".")[0].replace("[]", "") for f in e.get("pay_if") or {})
        return out

    def templates(self, tool, args):
        """The templates a call of this tool is judged by: its `dest`, or a `dest_if` field's when the call's value
        is one it names (a string, letter case aside)."""
        e = self.tools.get(tool) or {}
        for f, by in sorted((e.get("dest_if") or {}).items()):
            v = args.get(f) if isinstance(args, dict) else None
            if isinstance(v, str):
                for val, ts in sorted(by.items()):
                    if v.lower() == val.lower():
                        return list(ts)
        return list(e.get("dest") or [])

    def why_unnamed(self, tool, args, account=None):
        """Why this call is judged as UNNAMED, in words for the agent and the owner (its `unnamed` entry's why, or
        the optional fields it gives only in part); None when it isn't."""
        un = self.unnamed(tool, args)
        if un is not None:
            return un.get("why") or "it acts where its call doesn't say"
        e = self.tools.get(tool) or {}
        if e.get("partial"):
            return None
        for t in self.templates(tool, args):
            try:
                expand(t, args, account)
            except Partial as p:
                return ("the call gives %s without %s, and the map doesn't say where the server acts then" % (
                    " and ".join(p.given), " and ".join(p.left)))
            except DestRefused:
                pass
        return None

    def unnamed(self, tool, args):
        """The tool's `unnamed` entry if this call doesn't name where it acts, else None."""
        un = (self.tools.get(tool) or {}).get("unnamed")
        if not un:
            return None
        if "when_set" in un:
            # only a call that gives one of these fields, as anything but false or null, acts where it doesn't say
            # (create_or_update_file's allow_symlink_write retargets a link: J4 item 1)
            got = args if isinstance(args, dict) else {}
            return un if any(f in got and got[f] is not None and got[f] is not False for f in un["when_set"]) \
                else None
        for field, values in (un.get("unless") or {}).items():
            v = args.get(field) if isinstance(args, dict) else None
            if isinstance(v, str) and v.lower() in [x.lower() for x in values]:
                return None                              # one of the values whose place the call names
        return un

    def notes(self):
        """[(tool, line)]: what the owner is told of the map's tools when they pin, and in status."""
        out = []
        for name, e in sorted(self.tools.items()):
            if e.get("hide"):
                continue
            un = e.get("unnamed")
            if un:
                out.append((name, "%s. %s judged as naming a place that can't be listed: refused (a read marked any "
                                  "still reads), never proposed%s" % (
                                      un.get("why") or "it acts where its call doesn't say",
                                      "Such a call is" if un.get("unless") or un.get("when_set") else
                                      "Every call is",
                                      "; a call names its place only when %s" % "; ".join(
                                          "%s is %s" % (f, ", ".join(v)) for f, v in sorted(un["unless"].items()))
                                      if un.get("unless") else
                                      "; a call names its place only when it leaves %s out (or false)" % " and ".join(
                                          un["when_set"]) if un.get("when_set") else "")))
            if e.get("note"):
                out.append((name, e["note"]))
            if e.get("pay_if"):
                out.append((name, "a call that names Copilot in %s pays (GitHub bills the work it starts): refused on "
                                  "every call in v0, never proposed" % " or ".join(
                                      "%s (%s)" % (f.replace("[]", ""), "a login" if k == "login" else "@copilot in "
                                                   "its text") for f, k in sorted(e["pay_if"].items()))))
            if e.get("partial") == "none":
                out.append((name, "a call that gives only some of %s acts as if it gave none of them (the server "
                                  "ignores them): judged as naming no place from them" % _optionals(e)))
            elif e.get("partial") == "refuse":
                out.append((name, "%s go together: a call that gives only some of them is refused" % _optionals(e)))
            for f, by in sorted((e.get("dest_if") or {}).items()):
                for val, ts in sorted(by.items()):
                    out.append((name, "a call whose %s is %s is judged at %s, as the server acts there" % (
                        f, val, ", ".join(ts))))
            fills = sorted({(p[2], p[3][1], p[3][0]) for t in e.get("dest") or [] for p in _parse(t)[0]
                            if isinstance(p[3], tuple)})
            if fills:
                out.append((name, "; ".join("a call that leaves %s out acts at %s, as the server fills it: judged "
                                            "there" % (f, ("its " + o) if k == "field" else o) for f, o, k in fills)))
            if any(p[3] == "account" for t in e.get("dest") or [] for p in _parse(t)[0]):
                out.append((name, "a call that leaves %s out acts in the login's own account: judged there when the "
                                  "config names it (account), refused when it doesn't" % ", ".join(sorted(
                                      p[2] for t in e.get("dest") or [] for p in _parse(t)[0] if p[3] == "account"))))
        return out

    def dests(self, tool, args, account=None):
        """The destinations a call names, as its map says: a sorted list ([] for a tool that names no place), or None
        for a tool the map doesn't name (judged as naming no place). DestRefused when a mapped field is missing, empty
        or not plain. A call that doesn't name where it acts (`unnamed`) names UNNAMED, and its mapped destinations
        only with `keep`. account: the login's own account, as the broker's config names it, for {field|@account}."""
        e = self.tools.get(tool)
        if e is None:
            return None
        for f in e.get("plain") or []:
            # a path the call gives that names no place of its own (the place is its repo) is still a plain path,
            # so it can't climb out of the repo it is judged at (J4 item 1)
            v = args.get(f) if isinstance(args, dict) else None
            if v is None or v == "":
                continue
            pv = _plain_value(v)
            # a path of only / is the repo's root; a trailing / on a folder is taken here (J18 generalist L4): the call
            # is judged at its repo, and the path only has to stay inside it
            if pv is None or (pv.strip("/") and _path(pv.rstrip("/")) is None):
                raise DestRefused("%s isn't plain (an empty, `.` or `..` segment, or not plain text)" % f)
        un = self.unnamed(tool, args)
        out = {UNNAMED} if un is not None else set()
        for template in self.templates(tool, args) if un is None or un.get("keep") else []:
            try:
                got = expand(template, args, account)
            except Partial as p:
                # optional fields given only in part: where the server acts then is what the map says, or can't be
                # told (J3 item 1)
                if e.get("partial") == "none":
                    continue                             # the server ignores them: no place from this template
                if e.get("partial") == "refuse":
                    raise DestRefused("%s and %s go together: give both or neither" % (
                        " and ".join(p.given), " and ".join(p.left)))
                out.add(UNNAMED)
                continue
            for d in got:
                if len(d) > MAX_DEST:
                    raise DestRefused("a destination from %s is longer than %d characters" % (template, MAX_DEST))
                out.add(canon(d))
                if len(out) > MAX_EXPANDED:
                    raise DestRefused(TOO_MANY % MAX_EXPANDED)
        return sorted(out)

    def judged_paths(self, tool):
        """(places, selectors): the field paths this tool's entry judges as places (its templates' fields and the
        fields they fall back to: files[].path, owner), and those it reads but that name no place (dest_if's and
        unnamed's fields, plain's paths, pay_if's fields: method, path, reviewers). A field under a place field is
        judged with it (a place's value must be plain text, so a call giving anything under it is refused); one under
        a selector isn't, and counts as judged only where the map lists it as known (J7 item 8)."""
        e = self.tools.get(tool) or {}
        places, sel = set(), set()
        templates = list(e.get("dest") or [])
        for f, by in (e.get("dest_if") or {}).items():
            sel.add(f)
            for ts in by.values():
                templates.extend(ts)
        for t in templates:
            for _, _, field, opt in _parse(t)[0]:
                places.add(field)
                if isinstance(opt, tuple) and opt[0] == "field":
                    places.add(opt[1])
        sel.update(((e.get("unnamed") or {}).get("unless") or {}).keys())
        sel.update((e.get("unnamed") or {}).get("when_set") or [])
        sel.update(e.get("plain") or [])
        sel.update(e.get("pay_if") or {})
        return places, sel

    def unjudged(self, tools):
        """The input fields of the server's served tools (its tools/list answer, those the map doesn't hide), at any
        depth (files[].path), that the map neither judges (judged_paths, or a field above them) nor lists as known:
        ["tool.field"], [] when there are none (J6 item 5). A tool whose schema takes fields it doesn't name
        (additionalProperties, or no properties at all) is "tool.*": none of those can be judged; so is a field whose
        schema is open in a way schema_paths can't follow (open_shapes: additionalProperties below the top, a $ref,
        items given as a list or prefixItems), "tool.field.*" (J7 item 8)."""
        out = []
        for t in tools:
            if not isinstance(t, dict) or not isinstance(t.get("name"), str) or self.hidden(t["name"]):
                continue
            name = t["name"]
            schema = t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {}
            if not isinstance(schema.get("properties"), dict) or schema.get("additionalProperties") is True or \
                    isinstance(schema.get("additionalProperties"), dict) or "$ref" in schema:
                out.append("%s.* (it takes fields its schema doesn't name)" % name)
                if not isinstance(schema.get("properties"), dict):
                    continue
            places, sel = self.judged_paths(name)
            known = set((self.tools.get(name) or {}).get("known") or [])
            out.extend("%s.%s" % (name, f) for f in schema_paths(schema)
                       if f not in known and f not in sel and not any(
                           f == j or f.startswith(j + ".") or f.startswith(j + "[]") for j in places))
            # an object naming no fields, or an array of anything, that the map lists as known was audited whole
            # (its contents name no place); every other open shape is flagged (J7 item 8, J8 low FR-L4)
            out.extend("%s.%s.* (its schema is open: %s)" % (name, f, why) for f, why in open_shapes(schema)
                       if not (f in known and why in AUDITABLE))
        return sorted(set(out))

    def fit(self, tools):
        """What in this map doesn't fit the server's tools (its tools/list answer): a mapped field that isn't in the
        tool's input schema. [] when it fits. A map may name tools the server doesn't serve (a server started with
        fewer of its toolsets): those are never listed or called."""
        by = {t.get("name"): t for t in tools if isinstance(t, dict)}
        out = []
        for name, e in sorted(self.tools.items()):
            if name not in by:
                continue
            sc = by[name].get("inputSchema")
            props = sc.get("properties") if isinstance(sc, dict) else None
            props = props if isinstance(props, dict) else {}   # a schema that isn't an object names no field (GEN-L4)
            for f in sorted(self.fields(name)):
                if f not in props:
                    out.append("%s's map names the field %s, which its schema doesn't" % (name, f))
        return out


# services whose places are an account, a repo and a path in it: the account and the repo are compared without letter
# case, as the service compares them, and the path inside the repo exactly, as git does (J4 item 7; the daemon's
# tools.canon does the same)
CASE_PATH = ("github",)


def schema_paths(schema, prefix=""):
    """Every input field a JSON schema names, at any depth, as a field path: a field holding an object with properties
    (or a list of them, or anyOf/oneOf/allOf of them) is the paths under it (files[].path, files[].content); any other
    field is itself (owner, labels, inputs). Sorted."""
    out = set()
    stack = [(schema, prefix, 0)]
    while stack:
        sc, pre, depth = stack.pop()
        if depth > 16:
            out.add(pre.rstrip("."))
            continue
        for k, v in sorted((sc.get("properties") or {}).items()) if isinstance(sc.get("properties"), dict) else []:
            p = pre + str(k)
            subs = []
            if not isinstance(v, dict):
                out.add(p)                               # a property that isn't a schema: a field, judged or not
                continue
            for x in [v] + [y for c in ("anyOf", "oneOf", "allOf") for y in (v.get(c) or [])
                            if isinstance(v, dict) and isinstance(v.get(c), list)]:
                if not isinstance(x, dict):
                    continue
                if isinstance(x.get("properties"), dict) and x["properties"]:
                    subs.append((x, p + "."))
                items = x.get("items")
                if isinstance(items, dict):
                    for y in [items] + [z for c in ("anyOf", "oneOf", "allOf") for z in (items.get(c) or [])
                                        if isinstance(items.get(c), list)]:
                        if isinstance(y, dict) and isinstance(y.get("properties"), dict) and y["properties"]:
                            subs.append((y, p + "[]."))
            if subs:
                stack.extend((x, q, depth + 1) for x, q in subs)
            else:
                out.add(p)
    return sorted(out)


def repo_name(repo):
    """A GitHub repo's name as GitHub reads it: a trailing .git, in any letter case, names the same repo (prod.git is
    prod, as the daemon's hook reads it: round 12 H2), so it is dropped, again while one is left, never down to
    nothing (J7 item 1)."""
    while len(repo) > 4 and repo[-4:].lower() == ".git":
        repo = repo[:-4]
    return repo


AUDITABLE = ("an object that names no fields", "an array whose items can be anything")


def extra_fields(value, schema, prefix=""):
    """The fields a call's input gives that its pinned schema doesn't name, at any depth where the schema names an
    object's properties (files[].owner in push_files, whose items name path and content only): the map judges only the
    fields it names, so such a field is refused, never sent (J10 low GEN-L6). Walked without recursion."""
    out, stack = set(), [(value, schema, prefix)]
    while stack:
        v, sc, pre = stack.pop()
        if not isinstance(sc, dict):
            continue
        if isinstance(v, dict):
            props = sc.get("properties")
            if isinstance(props, dict):
                for k, x in v.items():
                    if k not in props:
                        out.add(pre + str(k))
                    else:
                        stack.append((x, props[k], pre + str(k) + "."))
        elif isinstance(v, list) and isinstance(sc.get("items"), dict):
            for x in v:
                stack.append((x, sc["items"], (pre[:-1] if pre.endswith(".") else pre) + "[]."))
    return sorted(out)


def _types(x):
    t = x.get("type")
    return {t} if isinstance(t, str) else set(t) if isinstance(t, list) else set()


def open_shapes(schema):
    """[(field path, why)] for each input field below the top whose schema takes what schema_paths can't name: an
    object with additionalProperties (true, or a schema), a $ref, or items given as a list (or prefixItems). Such a
    field can carry a field no map judges, so a served tool with one isn't pinned (J7 item 8)."""
    out = []
    stack = [(schema, "", 0)]
    while stack:
        sc, pre, depth = stack.pop()
        if depth > 16 or not isinstance(sc, dict):
            continue
        for k, v in sorted((sc.get("properties") or {}).items()) if isinstance(sc.get("properties"), dict) else []:
            p = pre + str(k)
            if not isinstance(v, dict):
                continue                                 # not a schema: a field, flagged as unjudged (J9 low GEN-L4)
            for x in [v] + [y for c in ("anyOf", "oneOf", "allOf") for y in (v.get(c) or [])
                            if isinstance(v, dict) and isinstance(v.get(c), list)]:
                if not isinstance(x, dict):
                    continue
                ap = x.get("additionalProperties")
                if ap is True or isinstance(ap, dict):
                    out.append((p, "additionalProperties"))
                if "$ref" in x:
                    out.append((p, "$ref"))
                if isinstance(x.get("items"), list) or "prefixItems" in x:
                    out.append((p, "items given as a list"))
                # an object with no fields named takes any (J8 low FR-L4), as does an array whose items are any
                if _types(x) & {"object"} and not x.get("properties") and ap is not False:
                    out.append((p, "an object that names no fields"))
                if _types(x) & {"array"} and (x.get("items") is True or "items" not in x and "prefixItems" not in x):
                    out.append((p, "an array whose items can be anything"))
                if isinstance(x.get("properties"), dict):
                    stack.append((x, p + ".", depth + 1))
                items = x.get("items")
                if isinstance(items, dict):
                    for y in [items] + [z for c in ("anyOf", "oneOf", "allOf") for z in (items.get(c) or [])
                                        if isinstance(items.get(c), list)]:
                        if not isinstance(y, dict):
                            continue
                        ap = y.get("additionalProperties")
                        if ap is True or isinstance(ap, dict):
                            out.append((p + "[]", "additionalProperties"))
                        if _types(y) & {"object"} and not y.get("properties") and ap is not False:
                            out.append((p + "[]", "an object that names no fields"))
                        if "$ref" in y:
                            out.append((p + "[]", "$ref"))
                        if isinstance(y.get("properties"), dict):
                            stack.append((y, p + "[].", depth + 1))
    return sorted(set(out))


def canon(dest):
    """A destination as the daemon compares it: lower case, but the path inside a repo kept as written for a service
    in CASE_PATH (github:Acme/Site/Docs/x is github:acme/site/Docs/x), and the repo named as GitHub reads it: a
    trailing .git dropped (github:acme/Prod.GIT is github:acme/prod), a trailing / the repo itself (J7 item 1). The
    daemon's tools.canon does the same."""
    service, sep, body = dest.partition(":")
    if sep and service.lower() in CASE_PATH:
        parts = body.split("/", 2)
        if len(parts) == 3 and parts[2] == "":
            parts = parts[:2]
        if len(parts) >= 2:
            return "%s:%s" % (service.lower(), "/".join([parts[0].lower(), repo_name(parts[1].lower())] + parts[2:]))
    return dest.lower()


def _strings(v):
    """Every string in a value, at any depth (a list of logins, an object holding one), looked at without recursion."""
    out, stack = [], [v]
    while stack:                                         # the input is 4 MB at most: every string is looked at
        x = stack.pop()
        if isinstance(x, str):
            out.append(x)
        elif isinstance(x, dict):
            stack.extend(x.values())
        elif isinstance(x, list):
            stack.extend(x)
    return out


def _names_copilot(text, kind):
    """True if a login (kind "login") or a text (kind "mention") names Copilot as GitHub would read it."""
    if kind == "login":
        return "copilot" in text.lower()                 # Copilot, copilot-swe-agent, @app/copilot-...[bot]
    import html
    return any(COPILOT_MENTION.search(t) for t in (text, html.unescape(text)))


def _given(vals):
    return bool(vals) and not all(v is None or v == "" for v in vals)


def _optionals(e):
    """The optional fields of an entry's templates that hold two or more of them, named for the owner."""
    out = set()
    for t in e.get("dest") or []:
        opt = [p[2] for p in _parse(t)[0] if p[3] is True]
        if len(opt) > 1:
            out.update(opt)
    return ", ".join(sorted(out))


def expand(template, args, account=None):
    """The destinations one template names for a call. Partial when the call gives its optional fields only in part
    (some given, some left out; or one left out with a field after it given): what the server does then is the
    entry's to say (J3 item 1)."""
    parts, tail = _parse(template)
    gv = [_given(_get(args, p[2])) for p in parts]
    opt = [i for i, p in enumerate(parts) if p[3] is True]
    left = [i for i in opt if not gv[i]]
    hole = any(gv[j] for i in left for j in range(i + 1, len(parts)))
    if left and (len(left) < len(opt) or hole):
        raise Partial(template, [parts[i][2] for i, g in enumerate(gv) if g], [parts[i][2] for i in left])
    results = [""]
    given = False
    for text, sign, field, optional in parts:
        vals = _get(args, field)
        if isinstance(optional, tuple) and not _given(vals):
            # left out: the server fills it from another field, or with a fixed text (J3 item 1)
            vals = _get(args, optional[1]) if optional[0] == "field" else [optional[1]]
            if not _given(vals):
                raise DestRefused("%s is missing or empty, and so is %s, which the server takes in its place" % (
                    field, optional[1])) if optional[0] == "field" else DestRefused("%s is missing" % field)
        if sign == "+":
            # a path of only / is the repo's root: the repo itself, as if no path were named
            vals = ["" if isinstance(v, str) and v and not v.strip("/") else v for v in vals]
        if optional == "account" and (not vals or all(v is None or v == "" for v in vals)):
            if account is None:
                raise DestRefused("%s is missing: with none the call acts in the login's own account, which the call "
                                  "doesn't name and the broker's config doesn't either (account), so name %s" % (
                                      field, field))
            vals = [account]
        if not vals or all(v is None or v == "" for v in vals):
            if optional:
                # dropped, with the separator before it (never the server's own colon)
                results = [r + (text[:-1] if text and text[-1] in "/" else text) for r in results]
                continue
            raise DestRefused("%s is missing or empty" % field)
        got = []
        for v in vals:
            if v is _NOTALIST:
                raise DestRefused("%s isn't a list of objects that each give %s" % (
                    field.split("[]")[0], field.split("[]")[-1].lstrip(".") or "a value"))
            p = _path(v) if sign == "+" else _segment(v)
            if p is None:
                # said plainly: a trailing / is refused where the call is judged at its path (J18 generalist L4)
                raise DestRefused("%s isn't plain (an empty, `.` or `..` segment, a trailing /, or not plain text): "
                                  "name the path without them" % field)
            got.append(p)
        results = [r + text + g for r in results for g in got]
        given = True
        if len(results) > MAX_EXPANDED:
            raise DestRefused(TOO_MANY % MAX_EXPANDED)
    if not given:
        return []                                        # every field optional, and none given: no place from it
    out = []
    for r in results:
        r += tail
        server, _, body = r.partition(":")
        if not body.strip("/"):
            continue                                     # nothing named after the server: no place from this one
        if body.startswith("/") or "//" in body:
            # a place with an empty segment names nothing true (github:/infra): never judged as one (J3 item 1)
            raise DestRefused("%s names a place with an empty part" % template)
        out.append(r)
    return out


def map_problem(data):
    if not isinstance(data, dict):
        return "a map is a JSON object"
    for k in data:
        if k not in ("server", "hosts", "tools", "note", "source", "unmapped"):
            return "a map holds %s, which isn't part of one" % str(k)[:40]
    if data.get("unmapped", "hide") not in ("hide", "write"):
        return "a map's unmapped is hide (a tool it doesn't name is hidden) or write (judged as a write naming no place)"
    if not isinstance(data.get("server"), str) or not SERVER.fullmatch(data["server"]):
        return "a map's server is 1 to 32 of a-z, 0-9 and -"
    if not isinstance(data.get("hosts", []), list) or not all(isinstance(h, str) for h in data.get("hosts", [])):
        return "a map's hosts are a list of host names"
    tools = data.get("tools")
    if not isinstance(tools, dict):
        return "a map's tools are an object"
    for name, e in tools.items():
        if not isinstance(e, dict):
            return "%s's entry isn't an object" % name
        for k in e:
            if k not in TOOL_FIELDS:
                return "%s holds %s, which a tool's entry doesn't (%s)" % (name, k, ", ".join(TOOL_FIELDS))
        if e.get("hide") and "class" not in e and "dest" not in e:
            continue                                     # hidden, and nothing else said of it
        if e.get("class") not in CLASSES:
            return "%s's class is one of %s" % (name, ", ".join(CLASSES))
        if not isinstance(e.get("dest"), list):
            return "%s's dest is a list of destinations ([] for none)" % name
        dif = e.get("dest_if", {})
        if not isinstance(dif, dict) or len(dif) > 1 or not all(
                isinstance(f, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", f) and isinstance(by, dict) and by and
                all(isinstance(v, str) and v and isinstance(ts, list) for v, ts in by.items())
                for f, by in dif.items()):
            return "%s's dest_if is {field: {value: [destinations]}}, one field" % name
        if e.get("partial", "none") not in PARTIAL:
            return "%s's partial is one of %s" % (name, ", ".join(PARTIAL))
        if "reaches_paths" in e and not isinstance(e["reaches_paths"], bool):
            return "%s's reaches_paths is true or false" % name
        for t in list(e["dest"]) + [t for by in dif.values() for ts in by.values() for t in ts]:
            if not isinstance(t, str) or not t.startswith(data["server"] + ":") and not t.startswith("web:"):
                return "%s's destination %r names its server first (%s:...)" % (name, t, data["server"])
            try:
                parts, _ = _parse(t)
            except MapError as err:
                return str(err)
            if not parts:
                return "%s's destination %s names no field" % (name, t)
        if e.get("outside", 0) not in (0, 1):
            return "%s's outside is 0 or 1" % name
        pl = e.get("plain", [])
        if not isinstance(pl, list) or not all(isinstance(f, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", f)
                                               for f in pl):
            return "%s's plain is a list of top-level fields that must be plain paths" % name
        pi = e.get("pay_if", {})
        if not isinstance(pi, dict) or not all(isinstance(f, str) and FIELD_PATH.fullmatch(f) and k in PAY_KINDS
                                               for f, k in pi.items()):
            return "%s's pay_if is {field: login or mention}" % name
        kn = e.get("known", [])
        if not isinstance(kn, list) or not all(isinstance(f, str) and FIELD_PATH.fullmatch(f) for f in kn):
            return "%s's known is a list of its field paths that name no place" % name
        if "note" in e and not isinstance(e["note"], str):
            return "%s's note is a line of text" % name
        un = e.get("unnamed")
        if un is not None:
            if not isinstance(un, dict) or any(k not in UNNAMED_FIELDS for k in un):
                return "%s's unnamed is {unless or when_set, keep, why}" % name
            if "when_set" in un and ("unless" in un or not isinstance(un["when_set"], list) or not un["when_set"] or
                                     not all(isinstance(f, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", f)
                                             for f in un["when_set"])):
                return "%s's unnamed.when_set is [fields a call acts where it doesn't say by giving], never with " \
                       "unless" % name
            unless = un.get("unless", {})
            if not isinstance(unless, dict) or not all(
                    isinstance(f, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", f) and isinstance(v, list) and v and
                    all(isinstance(x, str) and x for x in v) for f, v in unless.items()):
                return "%s's unnamed.unless is {field: [the values whose place the call names]}" % name
            if un.get("keep", 0) not in (0, 1) or not isinstance(un.get("why", ""), str):
                return "%s's unnamed.keep is 0 or 1, and its why a line of text" % name
    return None
