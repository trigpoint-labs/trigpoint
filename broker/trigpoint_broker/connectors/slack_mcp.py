# SPDX-License-Identifier: Apache-2.0
"""Slack, as a small MCP server the broker runs as a stdio child (newline-delimited JSON-RPC), over Slack's Web API
with a bot token. Standard library only, and run on its own (python3 -I this file): it imports nothing of the broker.

    list_channels   read     conversations.list      the channels the bot can see
    get_user        read     users.info              one person's name and time zone (never their email)
    read_channel    read     conversations.history   a channel's messages: outside content
    add_reaction    write    reactions.add
    post_message    send     chat.postMessage        to one channel
    delete_message  delete   chat.delete

The broker's map (maps/slack.json) names each call's place as slack:<channel id>. A channel is named by its ID (C...,
G... or D...), never by its name: a name can be given to another channel, an ID can't. The token is read from
SLACK_BOT_TOKEN, which the broker sets in this process's environment only. Taking it out of os.environ keeps it from
any process this one starts; it does not take it out of /proc/PID/environ, which the kernel keeps as the process
started, and which the broker's user (this process's) and root can read, as they can GitHub's server's. It goes only
into the Authorization header of a request to Slack's API (https://slack.com/api, or a test's API on this machine's
loopback: SLACK_API_BASE), never into a result, an error or stderr. Redirects are refused, so the header never goes to another host. HTTPS_PROXY, when set, is the
egress proxy that lets through slack.com only."""
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

VERSION = "0.1.0"
API = "https://slack.com/api"
LOOPBACK_API = re.compile(r"http://127\.0\.0\.1:[0-9]{2,5}/api")
CHANNEL = re.compile(r"[CGD][A-Z0-9]{2,30}")
USER = re.compile(r"[UW][A-Z0-9]{2,30}")
TS = re.compile(r"[0-9]{1,10}(\.[0-9]{1,6})?")
EMOJI = re.compile(r"[a-z0-9_+'-]{1,100}")
CURSOR = re.compile(r"[A-Za-z0-9=+/_:-]{1,500}")
RESULT_MAX = 2 << 20
TEXT_MAX = 40000

TOKEN = os.environ.pop("SLACK_BOT_TOKEN", "")      # out of os.environ (for any child), not out of /proc/PID/environ
BASE = os.environ.get("SLACK_API_BASE", API).rstrip("/")


class ToolError(Exception):
    """A call that can't be made or that Slack refused: an error result, in words, never the token."""


def _obj(props, required=()):
    return {"type": "object", "properties": props, "required": list(required), "additionalProperties": False}


CH = {"type": "string", "description": "The channel's ID (C..., G... or D...), never its name.",
      "pattern": CHANNEL.pattern}
TSF = {"type": "string", "description": "A message's timestamp (its ID), as Slack gives it: 1712345678.123456.",
       "pattern": TS.pattern}
TOOLS = [
    {"name": "list_channels",
     "description": "List the channels the bot can see: ID, name, topic, purpose and member count.",
     "inputSchema": _obj({"limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 100},
                          "cursor": {"type": "string", "description": "next_cursor from the last page."},
                          "include_private": {"type": "boolean", "default": False}}),
     "annotations": {"readOnlyHint": True, "openWorldHint": True}},
    {"name": "get_user",
     "description": "One person's name, display name and time zone, by their user ID (U... or W...).",
     "inputSchema": _obj({"user": {"type": "string", "pattern": USER.pattern}}, ["user"]),
     "annotations": {"readOnlyHint": True, "openWorldHint": True}},
    {"name": "read_channel",
     "description": "Read a channel's messages, newest first. What people wrote there is shown as they wrote it.",
     "inputSchema": _obj({"channel": CH, "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                          "oldest": TSF, "latest": TSF,
                          "cursor": {"type": "string", "description": "next_cursor from the last page."}},
                         ["channel"]),
     "annotations": {"readOnlyHint": True, "openWorldHint": True}},
    {"name": "add_reaction",
     "description": "Add an emoji reaction to a message.",
     "inputSchema": _obj({"channel": CH, "timestamp": TSF,
                          "name": {"type": "string", "description": "The emoji's name, without colons.",
                                   "pattern": EMOJI.pattern}}, ["channel", "timestamp", "name"]),
     "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True}},
    {"name": "post_message",
     "description": "Post a message to one channel, or as a reply in a thread (thread_ts). Links aren't unfurled.",
     "inputSchema": _obj({"channel": CH, "text": {"type": "string", "minLength": 1, "maxLength": TEXT_MAX},
                          "thread_ts": TSF}, ["channel", "text"]),
     "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True}},
    {"name": "delete_message",
     "description": "Delete a message the bot posted.",
     "inputSchema": _obj({"channel": CH, "ts": TSF}, ["channel", "ts"]),
     "annotations": {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True}},
]
BY_NAME = {t["name"]: t for t in TOOLS}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ToolError("Slack's API answered with a redirect (HTTP %d), which isn't followed" % code)


def _opener():
    if BASE == API:
        proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
        handlers = [urllib.request.ProxyHandler({"https": proxy} if proxy else {})]
    else:
        handlers = [urllib.request.ProxyHandler({})]     # the loopback: never through a proxy
    return urllib.request.build_opener(_NoRedirect, *handlers)


OPENER = None


def slack(method, params):
    """One Web API call: POST, form-encoded, the token in the Authorization header. Slack's answer, or ToolError."""
    global OPENER
    if OPENER is None:
        OPENER = _opener()
    body = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None}).encode()
    req = urllib.request.Request(BASE + "/" + method, data=body, method="POST", headers={
        "Content-Type": "application/x-www-form-urlencoded; charset=utf-8", "Authorization": "Bearer " + TOKEN,
        "User-Agent": "trigpoint-broker-slack/" + VERSION})
    try:
        with OPENER.open(req, timeout=30) as r:
            raw = r.read(RESULT_MAX + 1)
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise ToolError("Slack is limiting this bot's calls: try again in %s s" % _digits(
                e.headers.get("Retry-After"), "a few"))
        raise ToolError("Slack's API answered HTTP %d" % e.code)
    except ToolError:
        raise
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise ToolError("Slack's API didn't answer (%s)" % type(getattr(e, "reason", e)).__name__)
    if len(raw) > RESULT_MAX:
        raise ToolError("Slack's answer is over %d bytes" % RESULT_MAX)
    try:
        j = json.loads(raw)
    except ValueError:
        raise ToolError("Slack's answer isn't JSON")
    if not isinstance(j, dict):
        raise ToolError("Slack's answer isn't an object")
    if not j.get("ok"):
        raise ToolError("Slack refused it: %s" % _code(j.get("error")))
    return j


def _digits(v, default):
    return v if isinstance(v, str) and v.isdigit() and len(v) < 6 else default


def _code(v):
    """Slack's error code (channel_not_found), and nothing else it sent."""
    return v if isinstance(v, str) and re.fullmatch(r"[a-z0-9_]{1,80}", v) else "an error it didn't name"


def _need(args, name, pattern, what):
    v = args.get(name)
    if not isinstance(v, str) or not pattern.fullmatch(v):
        raise ToolError("%s is %s" % (name, what))
    return v


def _opt(args, name, pattern, what):
    return None if args.get(name) is None else _need(args, name, pattern, what)


def _int(args, name, lo, hi, default):
    v = args.get(name, default)
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise ToolError("%s is a whole number from %d to %d" % (name, lo, hi))
    return v


def _s(v, most=4000):
    return v[:most] if isinstance(v, str) else None


def run(name, args):
    t = BY_NAME[name]
    extra = sorted(set(args) - set(t["inputSchema"]["properties"]))
    if extra:
        raise ToolError("%s takes no field named %s" % (name, ", ".join(map(str, extra))[:200]))
    chan = "a channel ID (C..., G... or D...), never a channel's name"
    ts = "a message timestamp, as Slack gives it (1712345678.123456)"
    if name == "list_channels":
        if args.get("include_private") not in (None, True, False):
            raise ToolError("include_private is true or false")
        j = slack("conversations.list", {
            "limit": _int(args, "limit", 1, 200, 100), "exclude_archived": "true",
            "types": "public_channel,private_channel" if args.get("include_private") else "public_channel",
            "cursor": _opt(args, "cursor", CURSOR, "next_cursor from the last page")})
        return {"channels": [{"id": _s(c.get("id"), 40), "name": _s(c.get("name"), 200),
                              "is_private": bool(c.get("is_private")),
                              "topic": _s((c.get("topic") or {}).get("value")),
                              "purpose": _s((c.get("purpose") or {}).get("value")),
                              "members": c.get("num_members") if isinstance(c.get("num_members"), int) else None}
                             for c in j.get("channels") or [] if isinstance(c, dict)],
                "next_cursor": _s((j.get("response_metadata") or {}).get("next_cursor"), 500) or None}
    if name == "get_user":
        j = slack("users.info", {"user": _need(args, "user", USER, "a user ID (U... or W...)")})
        u = j.get("user") if isinstance(j.get("user"), dict) else {}
        p = u.get("profile") if isinstance(u.get("profile"), dict) else {}
        return {"id": _s(u.get("id"), 40), "name": _s(u.get("name"), 200), "real_name": _s(u.get("real_name"), 200),
                "display_name": _s(p.get("display_name"), 200), "tz": _s(u.get("tz"), 80),
                "is_bot": bool(u.get("is_bot")), "deleted": bool(u.get("deleted"))}
    if name == "read_channel":
        j = slack("conversations.history", {
            "channel": _need(args, "channel", CHANNEL, chan), "limit": _int(args, "limit", 1, 200, 50),
            "oldest": _opt(args, "oldest", TS, ts), "latest": _opt(args, "latest", TS, ts),
            "cursor": _opt(args, "cursor", CURSOR, "next_cursor from the last page")})
        return {"channel": args["channel"],
                "messages": [{k: v for k, v in (("ts", _s(m.get("ts"), 40)), ("user", _s(m.get("user"), 40)),
                                                ("bot_id", _s(m.get("bot_id"), 40)),
                                                ("text", _s(m.get("text"), TEXT_MAX)),
                                                ("thread_ts", _s(m.get("thread_ts"), 40)),
                                                ("replies", m.get("reply_count") if isinstance(m.get("reply_count"),
                                                                                              int) else None),
                                                ("subtype", _s(m.get("subtype"), 80))) if v is not None}
                             for m in j.get("messages") or [] if isinstance(m, dict)],
                "has_more": bool(j.get("has_more")),
                "next_cursor": _s((j.get("response_metadata") or {}).get("next_cursor"), 500) or None}
    if name == "add_reaction":
        slack("reactions.add", {"channel": _need(args, "channel", CHANNEL, chan),
                                "timestamp": _need(args, "timestamp", TS, ts),
                                "name": _need(args, "name", EMOJI, "an emoji's name, without colons")})
        return {"ok": True}
    if name == "post_message":
        text = args.get("text")
        if not isinstance(text, str) or not text or len(text) > TEXT_MAX:
            raise ToolError("text is 1 to %d characters" % TEXT_MAX)
        j = slack("chat.postMessage", {"channel": _need(args, "channel", CHANNEL, chan), "text": text,
                                       "thread_ts": _opt(args, "thread_ts", TS, ts),
                                       "unfurl_links": "false", "unfurl_media": "false"})
        return {"channel": _s(j.get("channel"), 40), "ts": _s(j.get("ts"), 40)}
    if name == "delete_message":
        j = slack("chat.delete", {"channel": _need(args, "channel", CHANNEL, chan), "ts": _need(args, "ts", TS, ts)})
        return {"channel": _s(j.get("channel"), 40), "ts": _s(j.get("ts"), 40)}
    raise ToolError("no such tool")


def send(msg):
    sys.stdout.write(json.dumps(msg, ensure_ascii=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def handle(msg):
    mid, method = msg.get("id"), msg.get("method")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    if mid is None or not isinstance(method, str):
        return                                          # a notification or a response: nothing to answer
    if method == "initialize":
        want = params.get("protocolVersion")
        return send({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": want if want in ("2025-06-18", "2025-03-26", "2024-11-05") else "2025-06-18",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "trigpoint-slack", "version": VERSION}}})
    if method == "ping":
        return send({"jsonrpc": "2.0", "id": mid, "result": {}})
    if method == "tools/list":
        return send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
    if method == "tools/call":
        name, args = params.get("name"), params.get("arguments")
        if name not in BY_NAME:
            return send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "Unknown tool"}})
        if args is None:
            args = {}
        try:
            if not isinstance(args, dict):
                raise ToolError("the arguments aren't an object")
            out = run(name, args)
            res = {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}]}
        except ToolError as e:
            res = {"content": [{"type": "text", "text": "%s: %s" % (name, e)}], "isError": True}
        return send({"jsonrpc": "2.0", "id": mid, "result": res})
    send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}})


def main():
    if BASE != API and not LOOPBACK_API.fullmatch(BASE):
        sys.stderr.write("refused: SLACK_API_BASE is https://slack.com/api, or a test's API on 127.0.0.1\n")
        return 2
    if not TOKEN:
        sys.stderr.write("refused: no SLACK_BOT_TOKEN in the environment\n")
        return 2
    for line in sys.stdin:
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if isinstance(msg, dict):
            try:
                handle(msg)
            except Exception as e:                       # never a traceback: it could hold what a request held
                if msg.get("id") is not None:
                    send({"jsonrpc": "2.0", "id": msg.get("id"),
                          "error": {"code": -32603, "message": "fault (%s)" % type(e).__name__}})
    return 0


if __name__ == "__main__":
    sys.exit(main())
