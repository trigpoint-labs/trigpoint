# SPDX-License-Identifier: Apache-2.0
"""trigpoint-daemon: run the daemon, and its command-line twins.

  trigpoint-daemon serve --place PLACE --log-key LOG.KEY --state DIR [--port 7781]
  trigpoint-daemon open --state DIR                 print the local page's link
  trigpoint-daemon status --state DIR               today, the latch, what waits for you
  trigpoint-daemon pause --state DIR [--reason TEXT]
  trigpoint-daemon approvers --state DIR            approvers, and passkeys waiting for the owner key
  trigpoint-daemon owner-approval FILE --state DIR  record an owner's approval (trigpoint-disc approve wrote FILE)
  trigpoint-daemon decision accept|decline ID --state DIR   a proposal's decision, for an approver key elsewhere
  trigpoint-daemon approval FILE --state DIR        record that approval
  trigpoint-daemon check-lifts PLACE                check every lift row of a place's daemon log
  trigpoint-daemon run start|end JOB --state DIR    mark a job's run (its runner does this, not a timer)

The daemon holds the disc's log key and nothing else. A command never takes an owner's or an approver's key.
"""
import argparse
import http.client
import json
import os
import re
import sys


MANAGED_MCP = "/etc/claude-code/managed-mcp.json" if sys.platform != "darwin" else \
    "/Library/Application Support/ClaudeCode/managed-mcp.json"
RUNNERS = ("npx", "uvx", "uv", "bunx", "pnpx", "pipx", "yarn", "pnpm", "npm", "bun", "deno", "env", "sh", "bash",
           "zsh", "dash", "fish", "cmd", "powershell", "pwsh", "sudo", "nohup", "xargs", "timeout", "nice")
INTERPRETERS = ("node", "nodejs", "python", "python3", "ruby", "perl", "php", "java", "tsx", "ts-node")
LOADER_FLAGS = ("-r", "--require", "--import", "--loader", "--experimental-loader", "-c", "-e", "--eval", "-p",
                "--print", "-cp", "-classpath", "--classpath")
RISKY_ENV = ("PATH", "NODE_OPTIONS", "NODE_PATH", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONUSERBASE",
             "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "RUBYOPT", "RUBYLIB", "PERL5OPT", "PERL5LIB",
             "JAVA_TOOL_OPTIONS", "npm_config_prefix", "NPM_CONFIG_USERCONFIG", "HOME")


def _root_owned(path):
    """True when the file and every folder above it belong to root and only root may write them."""
    try:
        p = os.path.realpath(path)
        while True:
            st = os.stat(p)
            if st.st_uid != 0 or st.st_mode & 0o022:
                return False
            if p == os.path.dirname(p):
                return True
            p = os.path.dirname(p)
    except OSError:
        return False


def _github_name_problems(path):
    """A managed server that looks like GitHub's (its command or URL says github) under another name: the hook judges
    GitHub's places (each path inside the call's own repo, the broker's map's other rules) only under the name github
    (J12 low L5); under another its calls are judged as any server's."""
    try:
        with open(path) as f:
            servers = (json.load(f) or {}).get("mcpServers") or {}
    except (OSError, ValueError, AttributeError):
        return []
    out = []
    for name, sv in sorted(servers.items()) if isinstance(servers, dict) else []:
        if isinstance(sv, dict) and "github" in (str(sv.get("command") or "") + " " + str(sv.get("url") or "")).lower() \
                and str(name).lower() not in T_CASE_PATH:
            out.append("the managed MCP server %s looks like GitHub's, but the hook applies GitHub's rules only to a "
                       "server named github: name it github" % shown(name))
    return out


def _mcp_commands_unsafe(path):
    """Each stdio server in the managed MCP file that might load code the agent can write: anything but a program
    root owns, started by its absolute path, with every script it runs given by an absolute path root owns, no loader
    flag, and no environment that steers where code is found (round 25 fix reviewer L1; round 26 L1). A help, never a
    proof: DEPLOY's rule is the control. Nothing to say when the file isn't there or can't be read."""
    try:
        with open(path) as f:
            servers = (json.load(f) or {}).get("mcpServers") or {}
    except (OSError, ValueError, AttributeError):
        return []
    if not isinstance(servers, dict):
        return ["the managed MCP file's mcpServers isn't a block of named servers"]
    out = []
    for name, sv in sorted(servers.items()):
        if not isinstance(sv, dict) or not sv.get("command"):
            continue                                     # a remote server (url) starts nothing here
        cmd = str(sv["command"])
        args = [str(x) for x in (sv.get("args") or [])] if isinstance(sv.get("args"), list) else []
        base = os.path.basename(cmd).lower()
        why = None
        if not os.path.isabs(cmd):
            why = "a command found by name"
        elif base in RUNNERS or base.split(".")[0] in RUNNERS:
            why = "a runner or a shell"
        elif not _root_owned(cmd):
            why = "a program root doesn't own (or that others may change)"
        elif any(k in RISKY_ENV or k.upper() in RISKY_ENV for k in (sv.get("env") or {})):
            why = "an environment that steers where code is found"
        elif base.rstrip("0123456789.") in INTERPRETERS or base.startswith("python"):
            flags = [x for x in args if x.startswith("-")]
            if any(f in LOADER_FLAGS or f.split("=")[0] in LOADER_FLAGS for f in flags if f not in ("-I",)):
                why = "a flag that loads more code"
            elif base.startswith("python") and "-m" in args and not any(
                    f == "-I" or (f.startswith("-") and not f.startswith("--") and "I" in f) for f in flags):
                why = "python -m without -I, which looks in the folder it starts in"
            else:
                script = next((x for x in args if not x.startswith("-")), None)
                if base.startswith("python") and any(f == "-m" or (f.startswith("-") and not f.startswith("--")
                                                                    and f.endswith("m")) for f in flags):
                    script = None                        # a module, isolated by -I
                if script is not None and (not os.path.isabs(script) or not _root_owned(script)):
                    why = "a script that isn't an absolute path root owns"
        if why:
            out.append("the MCP server %s is started by %s (%s): start it by the absolute path of a program root "
                       "installed, as DEPLOY.md says, or the agent may plant what it runs" % (
                           shown(name), shown(" ".join([cmd] + args)[:120]), why))
    return out


T_BROKER_SERVER = "trigpoint"                    # tools.BROKER_SERVER, without importing the list's module here
T_CASE_PATH = ("github",)                        # tools.CASE_PATH, the same way


def _canon(dest):
    """tools.canon: lower case, but the path inside a repo of a CASE_PATH service kept as written (J4 item 7), and
    its repo named as GitHub reads it: a trailing .git dropped, a trailing / the repo itself (J7 item 1)."""
    service, sep, body = dest.partition(":")
    if sep and service.lower() in T_CASE_PATH:
        parts = body.split("/", 2)
        if len(parts) == 3 and parts[2] == "":
            parts = parts[:2]
        if len(parts) >= 2:
            repo = parts[1].lower()
            while len(repo) > 4 and repo.endswith(".git"):
                repo = repo[:-4]
            return "%s:%s" % (service.lower(), "/".join([parts[0].lower(), repo] + parts[2:]))
    return dest.lower()


def broker_mcp_entry(port, pass_file):
    """The managed MCP file's entry for the tool broker: its one server, on this machine's loopback, its pass read
    from a file at connect time (a header helper), never written into a file every user can read."""
    import shlex
    helper = "/usr/bin/env -i %s -I -c %s %s" % (
        shlex.quote(os.path.abspath(sys.executable)),
        shlex.quote('import json,sys;print(json.dumps({"Authorization":"Bearer "+open(sys.argv[1]).read().strip()}))'),
        shlex.quote(pass_file))
    return {"mcpServers": {T_BROKER_SERVER: {"type": "http", "url": "http://127.0.0.1:%d/mcp" % port,
                                             "headersHelper": helper, "timeout": 660000}}}


def _managed_servers(path):
    try:
        if not _root_owned(path):
            return None
        with open(path) as f:
            servers = (json.load(f) or {}).get("mcpServers")
        return servers if isinstance(servers, dict) else None
    except (OSError, ValueError, AttributeError):
        return None


def broker_is_managed(path, port):
    """True when the managed MCP file (root's, and only root may change it or a folder above it) names the broker's
    server as an HTTP server on this machine's loopback at the broker's port: only then are calls to that server the
    broker's to judge (BL4). Anything else, and the hook judges them as it does every call."""
    servers = _managed_servers(path) or {}
    sv = servers.get(T_BROKER_SERVER)
    if not isinstance(sv, dict) or sv.get("command") is not None or sv.get("type") not in ("http", "streamable-http"):
        return False
    if _name_clashes(servers):
        # another server whose tools Claude Code would name mcp__trigpoint__...: they read as the broker's own, so
        # nothing is passed on unasked while one is there (J11 generalist L4, J12 item 3)
        return False
    return sv.get("url") in ("http://127.0.0.1:%d/mcp" % port, "http://localhost:%d/mcp" % port)


def cc_server_name(name):
    """A server's name as Claude Code puts it in its tools' names (mcp__NAME__TOOL): every character but a letter, a
    digit, _ and - made _ (J12 item 3: trigpoint., "trigpoint ", trigpoint._github)."""
    # as Claude Code's own regex does it (JavaScript, no u flag): per UTF-16 code unit, so a character outside the
    # Basic Multilingual Plane (an emoji) is two units, and becomes __ (J13 fix reviewer L1)
    return "".join(c if re.fullmatch(r"[a-zA-Z0-9_-]", c) else "_" * (2 if ord(c) > 0xFFFF else 1) for c in str(name))


def _name_clashes(servers):
    """The managed servers other than the broker's own entry whose tools would read as the broker's: their name, as
    Claude Code writes it, makes mcp__trigpoint__ a prefix of their tools' names (trigpoint_, trigpoint__x, trigpoint.,
    another entry that normalises to trigpoint), in any letter case."""
    out = []
    for n in servers or {}:
        if n == T_BROKER_SERVER:
            continue
        cc = cc_server_name(n).lower()
        raw = str(n)
        b = len(T_BROKER_SERVER)
        if (cc + "__").startswith(T_BROKER_SERVER.lower() + "__") or (
                raw[:b].lower() == T_BROKER_SERVER.lower() and len(raw) > b and
                not re.fullmatch(r"[a-zA-Z0-9-]", raw[b])):
            # and, whatever a future Claude Code makes of it, any character but a letter, a digit or - right after
            # "trigpoint" is a clash (J13 fix reviewer L1)
            out.append(n)
    return out


def _broker_mcp_problems(path, port):
    """What in the managed MCP file keeps the broker from being the only way to the agent's tools."""
    servers = _managed_servers(path)
    if servers is None:
        return ["the managed MCP file %s isn't there, isn't root's alone, or can't be read: until it names the broker, "
                "the hook judges the broker's calls itself and refuses them" % path]
    out = []
    if not broker_is_managed(path, port):
        out.append("the managed MCP file doesn't name %s as the broker at http://127.0.0.1:%d/mcp" % (
            T_BROKER_SERVER, port))
    others = sorted(n for n in servers if n != T_BROKER_SERVER)
    clash = _name_clashes(servers)
    if clash:
        out.append("the managed MCP file names a server whose name, as Claude Code writes it (every character but "
                   "letters, digits, _ and - made _), makes its tools read as the broker's (%s): the hook passes "
                   "nothing on to the broker, and judges every call itself, until it is renamed" % (
                       ", ".join(shown(n) for n in clash)))
    if others:
        out.append("the managed MCP file names other servers too (%s): their calls are judged by the hook, and their "
                   "credentials are only as safe as the agent's user" % ", ".join(shown(n) for n in others))
    return out


def shown(text):
    """Text from the agent or a phone, as a terminal shows it: every control character but a newline and a tab made
    visible (\\x1b, \\r, ...), so no escape sequence can hide or redraw what the owner reads (round 4 M2)."""
    out = []
    for ch in str(text):
        if ch in "\n\t" or (ch.isprintable() and not 0xD800 <= ord(ch) <= 0xDFFF):
            out.append(ch)
        else:
            out.append("\\x%02x" % ord(ch) if ord(ch) < 256 else "\\u%04x" % ord(ch))
    return "".join(out)


ANSWER_PUB = None           # the daemon's answer key (public half), when the caller checks it: the tool hook does


class DaemonBusy(Exception):
    """The daemon answered 503: it is reading its two large calls at once already (D17)."""


def _call(state, method, path, body=None, runner=False, token_file=None, port=None, header=None):
    try:
        return _call1(state, method, path, body, runner, token_file, port, header)
    except FileNotFoundError as e:
        print("refused: %s isn't there. %s" % (e.filename, "Give the runner's copy of runner.token with --token, and "
              "the daemon's port with --port." if runner else "Is --state the daemon's state folder?"),
              file=sys.stderr)
        sys.exit(3)
    except PermissionError as e:
        print("refused: can't read %s (this user isn't allowed to)." % e.filename, file=sys.stderr)
        sys.exit(3)
    except (ConnectionError, OSError) as e:
        tried = port
        if tried is None and state:
            try:
                with open(os.path.join(state, "agent_port" if header in ("agent", "tools") else "port")) as f:
                    tried = f.read().strip()
            except OSError:
                tried = "?"
        print("refused: nothing answered on port %s (%s). Is the daemon running, and on that port? (--port names it; "
              "the agent's port is the page's + 1 unless serve was given --agent-port)" % (tried, type(e).__name__),
              file=sys.stderr)
        sys.exit(3)


def _call1(state, method, path, body=None, runner=False, token_file=None, port=None, header=None):
    tf = token_file or os.path.join(state, "runner.token" if runner else "cli.token")
    from .keyfile import is_key_file
    if is_key_file(tf):
        # a key file given where a token goes is refused by its first characters, never read or sent (round 3 H1)
        print("refused: %s is a key file, not a token. Nothing in it was read past its first characters, and "
              "nothing was sent." % tf, file=sys.stderr)
        sys.exit(2)
    fd = os.open(tf, os.O_RDONLY | os.O_NONBLOCK)
    import stat as _stat
    if not _stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        # a pipe or a device never holds a token, and reading one could wait for ever (round 21 deploy L1)
        print("refused: %s isn't a plain file, so it holds no token." % tf, file=sys.stderr)
        sys.exit(2)
    with os.fdopen(fd, "rb") as f:
        raw = f.read(48)                                 # a token is 32 characters: nothing longer is a token
    token = raw.decode("ascii", "replace").strip()
    if len(raw) >= 48 or not token or any(not (ch.isalnum() or ch in "-_") for ch in token):
        print("refused: %s doesn't hold a token (one line of letters, digits, - and _)." % tf, file=sys.stderr)
        sys.exit(2)
    if port is None:
        # the port, from its own file: never the page's link, which opens an owner's session (reader M6); the agent's
        # own routes on the agent's port (round 6 red team L1)
        with open(os.path.join(state, "agent_port" if header in ("agent", "tools") else "port")) as f:
            port = int(f.read().strip())
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    data = json.dumps(body).encode() if body is not None else b""
    kind = header or ("runner" if runner else None)
    if not kind and len(data) > 300000:
        # what the owner's API refuses is said as that, before anything is sent (round 7 review, L1)
        print("refused: this request is too large for the daemon (%d bytes; one call takes 300000 at most). Nothing "
              "was sent." % len(data), file=sys.stderr)
        sys.exit(2)
    hdrs = {"Host": "localhost:%d" % port, "Content-Type": "application/json"}
    nonce = None
    if kind:
        # the runner's and the agent's tokens never travel: an HMAC proves them, and the answer proves the daemon
        # (round 4 M5)
        import hashlib
        import hmac
        import time as _t
        nonce = "%010d" % int(_t.time()) + os.urandom(11).hex()      # its time first: never good after a restart
        hdrs.update({"X-TP-Kind": kind, "X-TP-Nonce": nonce, "X-TP-Mac": hmac.new(
            token.encode(), b"%s-ask\n%s\n%s\n" % (kind.encode(), nonce.encode(), path.encode()) + data,
            hashlib.sha256).hexdigest(), "X-TP-Len-Mac": hmac.new(
            token.encode(), b"%s-len\n%s\n%s\n%d" % (kind.encode(), nonce.encode(), path.encode(), len(data)),
            hashlib.sha256).hexdigest()})
    else:
        # the command token (made fresh at each start, in the daemon's own folder) is never sent: a MAC over a fresh
        # nonce, the method, the path and the body's digest proves it (round 22 fixes M1; body: round 23 L1)
        import hashlib
        import hmac
        import time as _t
        nonce = "%010d" % int(_t.time()) + os.urandom(11).hex()
        hdrs["X-TP-CLI-Nonce"] = nonce
        hdrs["X-TP-CLI-Mac"] = hmac.new(token.encode(), b"cli\n%s\n%s\n%s\n%s" % (
            nonce.encode(), method.encode(), ("/api/" + path).encode(),
            hashlib.sha256(data or b"").hexdigest().encode()), hashlib.sha256).hexdigest()
    c.request(method, "/api/" + path, body=data or None, headers=hdrs)
    r = c.getresponse()
    raw = r.read()
    if not kind:
        # an owner's command believes only the daemon: its answer is MACed with the command token, which only the
        # daemon's own folder holds (round 21 deploy M1)
        import hashlib
        import hmac
        want = hmac.new(token.encode(), b"answer\n%s\n" % nonce.encode() + raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, r.getheader("X-TP-Answer-Mac") or ""):
            print("refused: what answered on port %d isn't the daemon (its answer doesn't carry the daemon's proof). "
                  "Is the daemon running? Nothing was done." % port, file=sys.stderr)
            sys.exit(3)
    if kind and r.status == 200:
        import hashlib
        import hmac
        want = hmac.new(token.encode(), b"answer\n%s\n" % nonce.encode() + raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, r.getheader("X-TP-Answer-Mac") or ""):
            print("refused: what answered on port %d isn't the daemon." % port, file=sys.stderr)
            sys.exit(3)
        if kind == "tools" and ANSWER_PUB is not None:
            # signed with the daemon's own key: the token's holder (the agent) can't make this (round 10 red H2)
            from . import tpcrypto as _C
            try:
                # over the request it answers too: a signed answer to another call never stands for this one (r11 M1)
                ok = _C.ed25519_verify(ANSWER_PUB, b"tools-answer\n%s\n%s\n" % (
                    nonce.encode(), hashlib.sha256(data).hexdigest().encode()) + raw,
                                       bytes.fromhex(r.getheader("X-TP-Answer-Sig") or ""))
            except Exception:
                ok = False
            if not ok:
                print("refused: what answered on port %d isn't the daemon (its answer isn't signed with the "
                      "daemon's key)." % port, file=sys.stderr)
                sys.exit(3)
    if kind == "tools" and r.status == 503:
        raise DaemonBusy()                               # the hook waits for a place (J3 item 3, the hook's route)
    if r.status == 413 and not kind:
        # only a proved answer says too large (round 8 review, L2): one without the daemon's proof is "isn't the
        # daemon", above, as any other
        print("refused: the request was too large for the daemon (HTTP 413: %d bytes sent; one call takes 300000 at "
              "most). Nothing was done." % len(data), file=sys.stderr)
        sys.exit(2)
    out = json.loads(raw or b"{}")
    if r.status != 200:
        print("refused: %s" % out.get("error", r.status), file=sys.stderr)
        sys.exit(1)
    return out


def _serve(serve, a):
    serve(a.place, a.log_key, a.state, a.port, a.dev, a.phone_origin, a.phone_rp_id, a.phone_base, a.relay,
          a.agent_port)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="trigpoint-daemon", description=__doc__.split("\n")[0])
    from . import __version__
    ap.add_argument("--version", action="version", version="trigpoint-daemon " + __version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("serve", help="run the daemon: it keeps the place and serves the local page on 127.0.0.1")
    p.add_argument("--place", required=True)
    p.add_argument("--log-key", required=True)
    p.add_argument("--state", required=True)
    p.add_argument("--port", type=int, default=7781)
    p.add_argument("--agent-port", type=int, help="the agent's own port, for proposals and tool calls only (default: "
                                                   "--port + 1); wall the agent's user from --port, not from this")
    p.add_argument("--phone-origin")
    p.add_argument("--phone-rp-id")
    p.add_argument("--phone-base")
    p.add_argument("--relay", help="the deployed relay's base URL, e.g. https://app.trigpoint.xyz/relay")
    p.add_argument("--dev", action="store_true", help="the stand-in controls (switch the local relay off)")
    for name, what in (("open", "print a link that lets one browser into the local page, once"),
                       ("status", "today's spend and calls, the latch, and what waits for you"),
                       ("approvers", "the approvers, and fresh decision files for the changes waiting for the owner key")):
        sub.add_parser(name, help=what).add_argument("--state", required=True)
    p = sub.add_parser("pause", help="pause the agent now: no signature needed")
    p.add_argument("--state", required=True)
    p.add_argument("--reason", default="Paused from the terminal")
    p = sub.add_parser("decision", help="write the decision to accept or decline a proposal, for an approver key "
                                        "on another machine (trigpoint-disc approve), then record it with approval")
    p.add_argument("what", choices=("accept", "decline"))
    p.add_argument("proposal")
    p.add_argument("--reason", default="other", choices=("line", "rubric", "not-reached", "style", "other"))
    p.add_argument("--line", default="")
    p.add_argument("--state", required=True)
    p = sub.add_parser("put-in", help="write the change that puts in an accepted proposal, for an approver key "
                                      "elsewhere; a paper's new text from --paper")
    p.add_argument("proposal")
    p.add_argument("--paper", help="for a paper proposal: the paper as it will be")
    p.add_argument("--class", dest="classes", action="append", default=[], metavar="SERVER/TOOL=CLASS",
                   help="for a tools proposal: what a new tool does (read, write, send, delete); a send by default")
    p.add_argument("--state", required=True)
    p = sub.add_parser("approval", help="record an approval trigpoint-disc approve wrote (any decision)")
    p.add_argument("file")
    p.add_argument("--state", required=True)
    p = sub.add_parser("propose", help="the agent's proposal, written by the daemon (the agent's own token copy)")
    p.add_argument("--id", required=True)
    p.add_argument("--target", required=True, help="caps, or paper:NAME")
    p.add_argument("--file", required=True)
    p.add_argument("--token", required=True, help="the agent's copy of agent.token")
    p.add_argument("--port", type=int, default=7782, help="the daemon's agent port (default 7782)")
    p.add_argument("--summary", help="one line in plain English, shown first (the exact change under it)")
    p = sub.add_parser("check-decision", help="on the owner key's machine: check an approver change's file says "
                                              "what it signs, and list the approvers after it")
    p.add_argument("file")
    p = sub.add_parser("owner-approval", help="record an approval the owner key made elsewhere (trigpoint-disc approve)")
    p.add_argument("file")
    p.add_argument("--state", required=True)
    p = sub.add_parser("lift", help="lift show: write the open lift of the pause in force (or, with --keep, the "
                                    "decision to keep it paused) for an approver key on another machine, as the "
                                    "local page shows it; record the signed one with owner-approval FILE")
    p.add_argument("what", choices=("show",))
    p.add_argument("--keep", action="store_true", help="the decision to keep the pause, not to lift it")
    p.add_argument("--out", help="write the decision here (default: STATE/approver-decisions/lift-HASH.decision.json)")
    p.add_argument("--state", required=True)
    p = sub.add_parser("check-lifts", help="check every lift in a place's, or an exported disc's, daemon log")
    p.add_argument("place")
    p = sub.add_parser("run", help="the job's runner marks a run's start and end")
    p.add_argument("what", choices=("start", "end"))
    p.add_argument("job")
    p.add_argument("--state", help="the daemon's state folder (the daemon's own user)")
    p.add_argument("--token", help="the runner's own copy of runner.token (the runner's user)")
    p.add_argument("--port", type=int, help="the daemon's port, with --token (default 7781)")
    p = sub.add_parser("tool-check", help="ask the daemon about one tool call (the harness hook or the broker)")
    p.add_argument("--server", required=True)
    p.add_argument("--tool", required=True)
    p.add_argument("--to", help="the destination the call touches as the call names it (acme/site, a channel, "
                                "a recipient, a URL): it is judged as the hook names it, github:acme/site, web:<host>")
    p.add_argument("--class", dest="cls", choices=("read", "write", "send", "delete", "pay"))
    p.add_argument("--state", help="the daemon's state folder")
    p.add_argument("--token", help="a copy of tools.token")
    p.add_argument("--port", type=int)
    p.add_argument("--wait", type=int, default=600, help="seconds to wait on a call marked ask every time")
    p.add_argument("--answer-pub", help="the daemon's answer key (answer.pub), to check its answers are its own")
    p = sub.add_parser("tool-hook", help="Claude Code's PreToolUse hook: reads the hook's JSON on stdin, asks the "
                                         "daemon, and blocks a refused call (exit 2)")
    p.add_argument("--state", help="the daemon's state folder")
    p.add_argument("--token", help="a copy of tools.token")
    p.add_argument("--port", type=int)
    p.add_argument("--answer-pub", help="the daemon's answer key (the hex in answer.pub): the hook blocks any answer "
                                        "not signed with it")
    p.add_argument("--broker-port", type=int, help="the tool broker's port: a call to its server (%s) is the "
                                                   "broker's to judge, so the hook passes it on without asking, "
                                                   "once the managed MCP file says that server is the broker "
                                                   "there" % "trigpoint")
    p = sub.add_parser("harness-settings", help="Claude Code settings that allow what the tool list allows, so the "
                                                "owner is never asked twice; the hook asks the daemon about each call")
    p.add_argument("--state", required=True)
    p.add_argument("--token", required=True, help="where the agent's user keeps its own copy of tools.token (the "
                                                  "state folder is the daemon's alone)")
    p.add_argument("--allow-shell", action="store_true",
                   help="don't deny the shell (Bash, PowerShell): only for an agent whose MCP servers' credentials "
                        "its user can't read; a shell otherwise reaches every listed service past the hook")
    p.add_argument("--broker", type=int, metavar="PORT",
                   help="the tool broker on 127.0.0.1:PORT fronts the agent's MCP servers: allow the list's tools "
                        "under its one server (trigpoint), and let the hook pass the broker's calls, which the broker "
                        "judges, so no call is judged twice")
    p.add_argument("--pass-file", help="with --broker: where the agent's user reads its broker pass (root owns it, "
                                       "the agent's group reads it)")
    p.add_argument("--user-settings", action="store_true",
                   help="print settings for the agent's own .claude/settings.json instead of managed settings: the "
                        "agent's user can rewrite that file, so the hook there is only as safe as the agent's word")
    p = sub.add_parser("add-standby", help="ask the owner key to add a standby approver: an approver key that may "
                                           "only lift a pause once or keep it")
    p.add_argument("entry", help="the standby key's public half (NAME.pub, from trigpoint-disc keygen --out NAME "
                                 "--role approver --kind es256), or its key entry")
    p.add_argument("--state", required=True)
    p = sub.add_parser("standby", help="(moved: the standby approver is its own program, trigpoint-standby)")
    p.add_argument("--key")
    p.add_argument("--state")
    p.add_argument("--token")
    p.add_argument("--port", type=int)
    p.add_argument("--once", action="store_true")
    p.add_argument("--every", type=int, default=60)
    p = sub.add_parser("allowlist", help="the signed allowlist: the hosts the agent may reach through the egress "
                                         "proxy (D24): import, propose, add, remove, show, check")
    asub = p.add_subparsers(dest="acmd", required=True)
    q = asub.add_parser("import", help="read an agent's existing setup and propose its allowlist; changes nothing "
                                       "unless --propose")
    q.add_argument("--hermes", action="append", default=[], metavar="DIR", help="a Hermes folder (config.yaml, .env)")
    q.add_argument("--claude-code", action="append", default=[], metavar="DIR",
                   help="a folder with Claude Code's .mcp.json, .claude.json or .claude/settings*.json")
    q.add_argument("--mcp", action="append", default=[], metavar="FILE", help="an MCP config file (JSON or YAML)")
    q.add_argument("--scan", action="append", default=[], metavar="DIR", help="code to read for URLs (the OpenAI "
                   "Agents SDK, LangGraph, Strands)")
    q.add_argument("--hosts", action="append", default=[], metavar="FILE", help="a plain list, HOST or HOST:PORT a line")
    q.add_argument("--from-record", action="store_true", help="the hosts the proxy refused, from the record "
                                                              "(needs --state)")
    q.add_argument("--state", help="the daemon's state folder: what is signed already, the record, --propose")
    q.add_argument("--propose", action="store_true", help="keep the lines for the local page, each to read and tick "
                   "(none starts ticked), and open one caps decision adding the lines ticked with --tick")
    q.add_argument("--tick", action="append", default=[], metavar="HOST[:PORT]", help="with --propose: tick a line "
                   "(one already waiting is ticked as it waits: a tick is never typing)")
    q.add_argument("--json", metavar="OUT", help="write the proposal (the lines to add, the table) as JSON")
    q = asub.add_parser("propose", help="open one caps decision from an import's --json file (its ticked lines)")
    q.add_argument("file")
    q.add_argument("--state", required=True)
    q.add_argument("--tick", action="append", default=[], metavar="HOST[:PORT]",
                   help="tick a line (one already waiting is ticked as it waits: a tick is never typing)")
    q = asub.add_parser("add", help="open one caps decision adding one line")
    q.add_argument("host", metavar="HOST[:PORT]")
    q.add_argument("--state", required=True)
    q.add_argument("--up-bytes-day", type=int)
    q.add_argument("--down-bytes-day", type=int)
    q.add_argument("--conns-day", type=int)
    q.add_argument("--ask", action="store_true", help="ask the owner every time a connection opens")
    q = asub.add_parser("remove", help="open one caps decision removing one line")
    q.add_argument("host", metavar="HOST[:PORT]")
    q.add_argument("--state", required=True)
    q = asub.add_parser("reset-state", help="only when the daemon can't read its allowlist state (net.json): keep the "
                                            "file beside it, renamed, and start the day's counts again")
    q.add_argument("--state", required=True)
    q = asub.add_parser("show", help="the allowlist in force, today's counts, and the hosts tried and refused")
    q.add_argument("--state", required=True)
    q = asub.add_parser("check", help="what the proxy would do with HOST[:PORT] now, and why")
    q.add_argument("host", metavar="HOST[:PORT]")
    q.add_argument("--state", required=True)
    p = sub.add_parser("digest", help="the hour of the day's one push, in the owner's time zone (with no --hour: "
                                      "says what it is)")
    p.add_argument("--hour", type=int)
    p.add_argument("--tz", help="a time zone name, e.g. UTC or Europe/Berlin (default: this machine's)")
    p.add_argument("--state", required=True)
    a = ap.parse_args(argv)
    try:
        # the commands that only talk to the daemon need nothing from the disc (round 8 stranger M1)
        # harness-settings needs only the running daemon and its state folder: an owner's root shell, without
        # TRIGPOINT_DISC, runs it as DEPLOY writes it (J9 item 7)
        if a.cmd not in ("tool-hook", "tool-check", "propose", "run", "status", "pause", "open", "digest", "approval",
                         "owner-approval", "standby", "harness-settings", "allowlist"):
            import trigpoint_disc  # noqa: F401
    except ImportError:
        print("refused: the daemon needs the disc's library, trigpoint_disc: install it, or set TRIGPOINT_DISC to "
              "its folder (see the README).", file=sys.stderr)
        return 2
    if a.cmd == "serve":
        from .keeper import Refused
        from .server import serve
        from trigpoint_disc import place as _place
        # not dumpable: its memory holds the log key, answer.key and broker.token, so the kernel writes no core for
        # it whatever core_pattern says (apport), and no other process of its user may read its memory (J8 item 11)
        try:
            import ctypes
            ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0)     # PR_SET_DUMPABLE 0
        except (OSError, AttributeError):
            pass
        try:
            return _serve(serve, a)
        except Refused as e:
            print("refused: %s" % e.msg, file=sys.stderr)
            return 2
        except FileNotFoundError as e:
            print("refused: %s isn't there." % e.filename, file=sys.stderr)
            return 2
        except (_place.DiscError, _place.NotUsable, ValueError) as e:
            print("refused: %s isn't a place the daemon can keep (%s)." % (a.place, str(e)[:200]), file=sys.stderr)
            return 2
    elif a.cmd == "open":
        import socket
        try:
            with open(os.path.join(a.state, "port")) as f:
                port = int(f.read().strip())
            socket.create_connection(("127.0.0.1", port), timeout=2).close()
            _call(a.state, "GET", "today")               # the daemon itself, not whatever holds its port (r21 M1)
        except PermissionError:
            # the state is the daemon's user's alone: said so, never "isn't running" (inside L7)
            print("refused: this user can't read %s, the daemon's state: run open as the daemon's user (for "
                  "example: sudo -u trigpoint trigpoint-daemon open --state %s)." % (a.state, a.state), file=sys.stderr)
            return 3
        except (OSError, ValueError):
            # a link from a start that has ended opens nothing (ST-L8)
            print("refused: the daemon isn't running for %s. Start it (systemctl start trigpoint-daemon, or "
                  "trigpoint-daemon serve), then run open again for a fresh link." % a.state, file=sys.stderr)
            return 3
        with open(os.path.join(a.state, "OPEN_LINK.txt")) as f:
            print(f.read().strip())
    elif a.cmd == "status":
        t = _call(a.state, "GET", "today")
        lim = _call(a.state, "GET", "limits")
        n = lambda k, one, many: "%d %s" % (k, one if k == 1 else many)
        latch = t["paused"]["reason"] if t["paused"]["paused"] else \
            "stopped: the disc is nearly full, so every agent call is refused" if t.get("disc_full") else "running"
        # (round 20 L3: never "running" while every call is refused)
        if t["paused"]["paused"] and not latch.startswith("paused"):
            latch = "paused: " + latch
        if t.get("unsound"):
            print("UNSOUND: %s. Every call is refused. Put the place back from your last export, or stop the daemon "
                  "and check it with trigpoint-verify." % shown(t["unsound"]))
        print("spend today US$%.2f of US$%.2f; %s" % (t["spend"], t["cap"], n(t["calls"], "model call", "model calls")))
        print(shown(latch.rstrip(".")))
        if t.get("standby_note"):
            print(t["standby_note"])                      # whether and when a standby may step in (round 17 L5)
        print("%s waiting%s; %s waiting for the owner key" % (n(t["waiting"], "proposal", "proposals"),
                                                            " (%s)" % ", ".join(shown(i) for i in t["waiting_ids"])
                                                            if t.get("waiting_ids") else "",
                                                          n(t["pending"], "passkey", "passkeys")))
        if t.get("to_put_in"):
            print("accepted, still to put in (on the local page, or trigpoint-daemon put-in ID): %s"
                  % ", ".join(t["to_put_in"]))
        if t.get("waived"):
            words = {"day_cents": "the day spend limit", "month_cents": "the month spend limit",
                     "day_calls": "the day's calls limit"}
            print("lifted until the period ends, then held again: %s" % ", ".join(
                "%s (this %s%s)" % (words.get(w.split(":")[0], w.split(":")[0]), w.split(":")[1],
                                    ", for tool calls with no run open" if w.split(":")[0] in (
                                        "calls_per_min", "sends_per_run", "sends_per_run_outside", "repeats_per_run",
                                        "new_dests_per_run", "asks_per_run") else "")
                for w in t["waived"]))
        dg = t.get("digest") or {}
        if "hour" in dg and t.get("phones"):
            # only with a paired phone: phone approvals and pushes come after this release (the stranger test, 12 Dec)
            print("the day's one push: %02d:00 %s" % (dg["hour"], dg.get("tz") or "this machine's time"))   # r18 L7
        ak = t.get("asks") or {}
        if ak:
            pushes = ("; %s sent%s" % (n(ak.get("pushes_week", 0), "push", "pushes"),
                                       "; %d tried and didn't land: check this computer can reach the push service"
                                       % ak["pushes_failed_week"] if ak.get("pushes_failed_week") else
                                       "" if t.get("phones_pushing") else
                                       " (no paired phone takes pushes: turn alerts on from the phone)")
                      if t.get("phones") else "")       # no phone, no pushes: phone approvals come after this release
            print("asked of you this week: %s, %s of them pauses (%s a week on average over %s)%s" % (
                n(ak["week"], "approval", "approvals"), ak["pauses"], ak["pauses_avg"],
                ak.get("avg_over", "the last four weeks"), pushes))
            if ak.get("limits_wrong"):
                print("more than %d pauses a week on average: the limits are wrong for this agent. Learned from its "
                      "runs: %s" % (3, "; ".join("%s: US$%.2f, %d calls, %d minutes a run" % (
                          j, v["run_cents"] / 100, v["run_calls"], v["run_s"] // 60)
                          for j, v in sorted((ak.get("suggest") or {}).items())) or "not enough runs yet"))
        for ask in t.get("asks_waiting") or []:
            if ask.get("via") == "egress":               # a connection to a host on the allowlist marked ask (D24)
                print("the agent waits on you: %s (marked ask every time; answer on the local page)"
                      % shown(ask["target"]))
                continue
            print("the agent waits on you: %s%s (marked ask every time; answer on the local page)"
                  % (shown(ask["target"].split(" to ")[0]), " to " + ", ".join(shown(d) for d in ask["dests"])
                     if ask.get("dests") else ""))               # the places in full, here (round 11 stranger L3)
        nt = t.get("net") or {}                         # the signed allowlist (D24)
        if nt.get("problem"):
            print("allowlist: signed, but it can't be read (%s): every connection to an outside host is refused"
                  % shown(nt["problem"]))
        elif nt.get("signed"):
            print("allowlist: %s; a host off it is refused before anything is sent" % n(nt.get("hosts", 0), "host",
                                                                                     "hosts"))
        else:
            print("allowlist: none signed: the agent reaches no outside host (trigpoint-daemon allowlist import)")
        for w in nt.get("warnings") or []:
            print("allowlist: warning: %s" % shown(w))
        if nt.get("tried"):
            print("allowlist: %s the agent tried %s on it: listed on the Limits page, unticked (allowlist show)"
                  % (n(nt["tried"], "host", "hosts"), "isn't" if nt["tried"] == 1 else "aren't"))
        if nt.get("pending"):
            print("allowlist: a change proposed from the command line waits for your signature on the local page")
        from . import tools as T
        raw = (lim.get("caps") or {}).get("tools")
        tl = T.readable(raw)
        if raw is not None and tl is None:              # round 26 fix reviewer L5
            print("tool list: signed, but it can't be read: every tool call is refused until a list that can is signed")
        else:
            print("tool list: %s" % (n(sum(len(v) for v in (tl.get("servers") or {}).values()), "tool", "tools") +
                                     "; a call off it is refused and recorded" if isinstance(tl, dict) else
                                     "none yet (the first run gathers what the agent reaches for)"))
            for line in canon_lines(lim.get("canon_notes") or []):
                print(shown(line))                       # J8 low FR-L3
            for line in case_lines(lim.get("case_notes") or []):
                print(shown(line))                       # J5 item 6
            for line in repo_read_lines(lim.get("repo_read_notes") or []):
                print(shown(line))                       # J6 item 1
            for line in ask_lines(lim.get("ask_notes") or []):
                print(shown(line))                       # J19 item 1
            for line in shape_lines(lim.get("shape_notes") or []):
                print(shown(line))                       # J20 item 1
        sb = (lim.get("caps") or {}).get("standby")
        if sb is not None and lim.get("standby_problem"):
            print("standby hand-over rules signed, but the daemon can't read them (%s), so the standby never acts"
                  % shown(lim["standby_problem"]))       # round 19 surfaces L4
        elif isinstance(sb, dict):
            print("standby approver rules signed: it may lift a burst of tool calls (calls_per_min, signed) once in "
                  "its period (a run, or a day with no run open), and keeps every other pause for you%s" % (
                "" if t.get("standby_keys") else "; no standby approver is added yet (trigpoint-daemon add-standby)"))
        elif t.get("standby_keys"):
            print("a standby approver is added, but no hand-over rules are signed, so it never acts")
        for x in (t.get("digest_view") or {}).get("skipped") or []:          # D20 (round 14 stranger L3)
            print("skipped while paused, not run later: %s at %s UTC" % (shown(x.get("job")), str(x.get("time"))[11:16]))
        for x in (t.get("digest_view") or {}).get("standby") or []:
            print("the standby %s at %s UTC: %s (%s)" % (x["what"], x["time"][11:16], shown(x["why"]),
                                                       shown(x.get("pause") or "the pause")))
        if t.get("disc_full"):
            print("the disc is nearly full (%d of %d members): the agent's calls stop; export it and start the agent "
                  "on a new disc" % tuple(t["disc_full"]))
        if t.get("kept_by_owner"):
            print("you signed to keep this pause: a standby leaves it to you")
        elif t.get("held_by_hand"):
            print("paused by hand on top of the limits' pause: a standby leaves it for a person")
        if t.get("second_approver"):
            print("one approver only: add a second (a passkey on another device, or the owner key on another "
                  "machine) before the agent goes live, so losing one never locks you out")
        if lim.get("unsigned"):
            # the daemon holds these by default; the disc's limits don't name them, so no one signed them (ST-M4)
            dv = lim.get("defaults") or {}
            print("defaults, not signed: %s. Sign limits on the local page to make them yours." % ", ".join(
                "%s %s" % (k, dv[k]) if k in dv else k for k in lim["unsigned"]))
    elif a.cmd == "pause":
        out = _call(a.state, "POST", "latch/pause", {"reason": a.reason})
        print("paused in this running daemon only: the place won't take a row (%s). Every call is refused." %
              shown(out.get("why")) if out.get("local") else
              "already paused; it's held for a person now, with your reason recorded (%s), so the standby won't lift "
              "it. Lifting it needs an approver's signature." % shown(a.reason or "none given") if out.get("held") else
              "already paused (the reason given now wasn't added). Lifting it needs an approver's signature."
              if out.get("already") else "paused. Lifting it needs an approver's signature.")
    elif a.cmd == "approvers":
        v = _call(a.state, "GET", "approvers")
        for k in v["approvers"]:
            print("approver  %s  %s:%s" % (shown(k["label"]), k["kind"], k["fingerprint"]))
        for pnd in v["pending"]:
            # a fresh decision for the owner key, an hour to approve it, kept over a restart
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", str(pnd.get("id"))):
                print("refused: a pending passkey's id isn't one the daemon makes; nothing was written.", file=sys.stderr)
                return 1                                 # round 21 deploy M1
            dec = _call(a.state, "GET", "approvers/%s/decision" % pnd["id"])
            path = os.path.join(a.state, "owner-decisions", "%s.decision.json" % pnd["id"])
            os.makedirs(os.path.dirname(path), exist_ok=True)
            fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)     # D13 (round 3 L12)
            with os.fdopen(fd, "w") as f:
                json.dump(dec, f, indent=1, sort_keys=True)
            os.replace(path + ".tmp", path)
            print("pending   %s (%s, %s), key %s: approve %s with the owner key before %s UTC" % (
                shown(pnd["label"]), pnd["surface"], pnd["added"], pnd["fingerprint"], path,
                dec["decision"]["expires_at"][11:16]))
            for c in dec.get("change", {}).get("adds", []):
                print("          it adds %s:%s (%s), and nothing else" % (c["kind"], c["fingerprint"], shown(c["label"])))
        for rm in v.get("removing", []):
            # a fresh one too, an hour to approve it (round 4 stranger L2)
            out = _call(a.state, "POST", "approvers/removing/%s" % rm["decision_hash"], {})
            print("removing  %s: approve %s with the owner key before %s UTC" % (
                ", ".join(rm["remove"]), out["decision_file"], out["expires_at"][11:16]))
    elif a.cmd == "propose":
        from .keyfile import is_key_file
        if is_key_file(a.file):
            print("refused: %s is a key file, not a proposal." % a.file, file=sys.stderr)
            return 2
        try:
            with open(a.file, "rb") as f:
                text = f.read(256 * 1024 + 1).decode("utf-8", "replace")
        except OSError as e:
            print("refused: can't read %s (%s)." % (a.file, e.strerror), file=sys.stderr)    # round 22 L6
            return 2
        body = {"id": a.id, "target": a.target, "text": text}
        if a.summary:
            body["summary"] = a.summary
        out = _call(None, "POST", "propose", body, token_file=a.token, port=a.port, header="agent")
        print("proposed %s (growth row %d). The owner decides." % (out["id"], out["seq"]))
    elif a.cmd == "check-decision":
        from .keyfile import is_key_file
        if is_key_file(a.file):
            print("refused: that is a key file, not a decision file.", file=sys.stderr)
            return 2
        from trigpoint_disc import fmt as _fmt, jcs as _jcs
        try:
            with open(a.file, "rb") as f:
                df = json.loads(f.read(1 << 20))
        except (OSError, ValueError) as e:
            print("refused: %s isn't a decision file this command reads (%s)." % (a.file, type(e).__name__),
                  file=sys.stderr)
            return 2
        if not isinstance(df, dict):
            print("refused: %s isn't a decision file." % a.file, file=sys.stderr)
            return 2
        st, d = df.get("statement"), df.get("decision") or {}
        if not isinstance(st, dict) or d.get("item") != "roles":
            print("refused: this file holds no roles statement to check (only approver changes carry one).",
                  file=sys.stderr)
            return 2
        if _fmt.digest(_jcs.dumps(st)) != d.get("after_sha256"):
            print("FAILS: the statement in this file is not what the decision signs (its digest isn't the decision's "
                  "after_sha256). Don't approve it.", file=sys.stderr)
            return 1
        before = df.get("statement_before")
        if not isinstance(before, dict) or _fmt.digest(_jcs.dumps(before)) != d.get("before_sha256"):
            print("FAILS: this file doesn't hold the statement in force now (its digest isn't the decision's "
                  "before_sha256), so what changes can't be shown. Don't approve it.", file=sys.stderr)
            return 1
        fps = lambda xs: sorted((e or {}).get("fingerprint") for e in (xs or []))
        changed = [k for k in sorted(set(st) | set(before)) if k not in ("approvers", "seq", "genesis_nonce") and st.get(k) != before.get(k)]
        if changed:
            # an approver change touches the approvers and nothing else: owners, the log key and the rest stay
            print("FAILS: this changes %s, not only the approvers. An approver change never does. Don't approve it."
                  % ", ".join(changed), file=sys.stderr)
            return 1
        added = sorted(set(fps(st.get("approvers"))) - set(fps(before.get("approvers"))))
        removed = sorted(set(fps(before.get("approvers"))) - set(fps(st.get("approvers"))))
        # an approver kept, but with its entry changed (its scope, above all: what it may sign), is a change the
        # file must name too; the daemon's approver changes never make one (round 7 red team M5)
        was = {(e or {}).get("fingerprint"): e for e in before.get("approvers") or []}
        altered = sorted(f for f, e in ((x.get("fingerprint"), x) for x in st.get("approvers") or [])
                         if f in was and {k: v for k, v in e.items() if k != "custody"} !=
                         {k: v for k, v in was[f].items() if k != "custody"})
        if altered:
            for f in altered:
                e, w = next(x for x in st["approvers"] if x.get("fingerprint") == f), was[f]
                print("it changes  %s: scope %s -> %s" % (shown(f), shown(",".join(w.get("scope") or ["any"])),
                                                         shown(",".join(e.get("scope") or ["any"]))), file=sys.stderr)
            print("FAILS: this changes an approver it keeps (what it may sign). An approver change from the daemon "
                  "never does. Don't approve it.", file=sys.stderr)
            return 1
        # the daemon's own standby label over a key the statement adds with no scope fails, before anything is said
        # to hold; a label that only mentions a standby ("Standby laptop") is the owner's word, not the daemon's
        # (round 24 generalist L1; round 25 fix reviewer L2)
        ch0 = df.get("change") or {}
        sc0 = {e.get("fingerprint"): e.get("scope") for e in st.get("approvers") or []}
        for c in ch0.get("adds", []):
            if (c.get("label") or "").strip().lower().startswith("a standby approver") and \
                    not sc0.get(c.get("fingerprint")):                      # any case (round 26 fix reviewer L4)
                print("FAILS: its label calls it a standby, but the statement adds it with no scope (a full approver). "
                      "Don't approve it.", file=sys.stderr)
                return 1
        if sorted(c.get("fingerprint") for c in ch0.get("adds", [])) != added or \
                sorted(c.get("fingerprint") for c in ch0.get("removes", [])) != removed:
            # before anything says it checks out (round 26 fix reviewer L4)
            print("FAILS: what the file says it adds or removes isn't what its statement says. Don't approve it.",
                  file=sys.stderr)
            return 1
        print("checks out: the decision signs exactly this roles statement. After it, the approvers are:")
        for e in st.get("approvers") or []:
            print("  %s:%s%s%s" % (shown(e.get("kind")), shown(e.get("fingerprint")),
                                   "  (origin %s)" % shown(e["origin"]) if e.get("origin") else "",
                                   "  (may sign only: %s)" % shown(", ".join(e["scope"])) if e.get("scope") else ""))
        ch = df.get("change") or {}
        labels = {c["fingerprint"]: c.get("label", "") for c in ch.get("adds", []) + ch.get("removes", [])}
        scopes = {e.get("fingerprint"): e.get("scope") for e in st.get("approvers") or []}
        for f in added:
            # what the key may sign is said from the statement it signs, never the daemon's label: a label calling
            # a full approver a standby fails (round 24 generalist L1)
            sc = scopes.get(f)
            said = ("may sign only: %s" % ", ".join(sc)) if sc else "a full approver: may sign anything an approver can"
            print("it adds     %s (%s; %s)" % (shown(f), shown(labels.get(f, "no label")), shown(said)))
        for f in removed:
            print("it removes  %s (%s)" % (shown(f), shown(labels.get(f, "no label"))))
        print("owners and the log key: unchanged")
    elif a.cmd == "put-in":
        import urllib.parse as _up
        cl = dict(x.split("=", 1) for x in a.classes if "=" in x)
        bad = [x for x in a.classes if "=" not in x or x.split("=", 1)[1] not in ("read", "write", "send", "delete")]
        if bad:                                          # never ignored quietly (round 12 stranger L6)
            print("refused: --class takes SERVER/TOOL=read, write, send or delete (paying is never allowed): %s"
                  % ", ".join(shown(x) for x in bad), file=sys.stderr)
            return 2
        v = _call(a.state, "GET", "proposals/%s%s" % (a.proposal, "?classes=" + _up.quote(json.dumps(cl)) if cl else ""))
        if v.get("paper_now") is not None or (v.get("target") or "").startswith("paper:"):
            if not a.paper:
                print("refused: a paper is put in as you write it: give --paper FILE (the paper as it will be).",
                      file=sys.stderr)
                return 2
            from .keyfile import is_key_file
            if is_key_file(a.paper):
                print("refused: %s is a key file, not a paper. Nothing in it was read past its first characters, "
                      "and nothing was sent." % a.paper, file=sys.stderr)                 # round 5 H2
                return 2
            with open(a.paper, "rb") as f:
                co = _call(a.state, "POST", "proposals/%s/carry" % a.proposal,
                           {"content": f.read(256 * 1024 + 1).decode("utf-8")})
        elif v.get("carry_out"):
            co = v["carry_out"]
        else:
            print("refused: %s" % shown(v.get("cant_carry_out") or "proposal %s is %s, with nothing to put in."
                                         % (a.proposal, v.get("status"))), file=sys.stderr)
            return 1
        # the decision file is written before anything is printed, so output cut short (| head) never leaves the
        # last one in its place (round 9 stranger L13)
        dec = _call(a.state, "GET", "decisions/%s" % co["decision_hash"])
        path = os.path.join(a.state, "approver-decisions", "%s-put-in.decision.json" % a.proposal)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(dec, f, indent=1, sort_keys=True)
        os.replace(path + ".tmp", path)
        for sv, n, c in v.get("tools_added") or []:
            print("new tool %s/%s: %s%s" % (shown(sv), shown(n), shown(c), "" if cl else " (say otherwise with --class "
                                                                                       "%s/%s=read)" % (shown(sv), shown(n))))
        if not a.paper:
            for c in v.get("changes", []):
                # an unset value is named as the page names it, never Python's None (round 19 surfaces L2)
                def said(v, dflt):
                    # unset and held by a default: the default's number, as the page says it (round 21 L2)
                    return ("%s (the daemon's default, not signed)" % shown(dflt)) if v is None and dflt is not None \
                        else "not set" if v is None else ("an empty block (present, every number in it at its default)" if v == {} else
                                                          shown(json.dumps(v, sort_keys=True)) if isinstance(v, dict)
                                                          else "[] (an empty list; a job's models: [] lets no model run)" if v == [] else
                                                          shown(json.dumps(v)) if isinstance(v, list) else shown(v))   # as the page says it (r23 M1, r24 M1)
                print("  %s: %s -> %s" % (shown(c["what"]), said(c.get("now"), c.get("now_default")),
                                          said(c.get("after"), c.get("after_default"))))
        print(shown(co["content"]))
        print("approve %s with an approver key before %s UTC (trigpoint-disc approve), then: trigpoint-daemon "
              "approval FILE --state %s" % (path, dec["decision"]["expires_at"][11:16], a.state))
    elif a.cmd == "decision":
        if a.what == "accept":
            v = _call(a.state, "GET", "proposals/%s" % a.proposal)
            if v.get("status") != "waiting":
                print("refused: proposal %s is %s, not waiting." % (a.proposal, v.get("status")), file=sys.stderr)
                return 1
        else:
            v = _call(a.state, "POST", "proposals/%s/decline" % a.proposal, {"reason": a.reason, "line": a.line})
            print("decline: %s. %s" % (shown(v["decision"]["reason"]), shown(v["decision"].get("line", ""))))
        print("proposal %s, a change to %s:\n%s" % (shown(a.proposal), shown(v["decision"].get("target")),
                                                   shown(v["content"])))
        tw = v.get("tools_wanted")
        if tw is None and a.what != "accept":            # a decline names them too (round 13 stranger L2)
            try:
                tw = _call(a.state, "GET", "proposals/%s" % a.proposal).get("tools_wanted")
            except SystemExit:
                tw = None
        for w in tw or []:                               # the digests above, named in full (round 11 stranger L3)
            print("  destination %s is %s (%s)" % (shown(w.get("digest") or "-"), shown(w.get("to") or "none"),
                                                   shown(w["tool"])))
        dec = _call(a.state, "GET", "decisions/%s" % v["decision_hash"])
        path = os.path.join(a.state, "approver-decisions", "%s-%s.decision.json" % (a.proposal, a.what))
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        os.chmod(os.path.dirname(path), 0o700)                       # the state's alone (round 4 stranger L4)
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(dec, f, indent=1, sort_keys=True)
        os.replace(path + ".tmp", path)
        print("approve %s with an approver key before %s UTC (trigpoint-disc approve), then: trigpoint-daemon "
              "approval FILE --state %s" % (path, dec["decision"]["expires_at"][11:16], a.state))
    elif a.cmd == "lift":
        # the same GET the local page makes (latch/lift, latch/keep): no new authority, and nothing is signed here
        v = _call(a.state, "GET", "latch/keep" if a.keep else "latch/lift")
        item = "keep" if a.keep else "lift"
        print("the pause in force: %s (since %s)" % (shown(v.get("reason") or "-"), shown(v.get("since") or "-")))
        if v.get("pause_line"):
            print("  %s" % shown(v["pause_line"]))
        if v.get("waives"):
            print("  lifting it waives, for what is left of its period: %s" % shown(json.dumps(v["waives"],
                                                                                           sort_keys=True)))
        h = v["decision_hash"]
        path = a.out or os.path.join(a.state, "approver-decisions", "%s-%s.decision.json" % (item, h[:16]))
        if not a.out:
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
            os.chmod(os.path.dirname(path), 0o700)
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"decision": v["decision"], "h": h}, f, indent=1, sort_keys=True)
        os.replace(path + ".tmp", path)
        print("wrote %s (the decision to %s, hash %s)" % (path, "keep the pause" if a.keep else "lift the pause", h))
        print("sign it with an approver key where the key is, before %s UTC: its hash with the disc's own library "
              "(trigpoint_disc.roles LocalKey.approve of approval.decision_hash; trigpoint-disc approve signs the "
              "disc's own decisions only), written as {\"decision\": ..., \"approval\": ...}; then: trigpoint-daemon "
              "owner-approval FILE --state %s" % (v["decision"]["expires_at"][11:16], a.state))
    elif a.cmd in ("owner-approval", "approval"):
        from .keyfile import is_key_file
        if is_key_file(a.file):
            print("refused: that is a key file, not an approval. Approve where the owner key is (trigpoint-disc "
                  "approve), and give this command the approval it writes.", file=sys.stderr)
            return 2
        try:
            with open(a.file, "rb") as f:
                given = json.loads(f.read(1 << 20))
        except (OSError, ValueError) as e:
            print("refused: %s is not an approval file (%s)" % (a.file, type(e).__name__), file=sys.stderr)
            return 2
        out = _call(a.state, "POST", "approvers/owner-approval", given)
        print("recorded: %s row %d" % (out.get("log", "lock"), out["seq"]))
    elif a.cmd == "run":
        if not a.state and not a.token:
            print("refused: give --state (the daemon's folder) or --token (the runner's copy of runner.token).",
                  file=sys.stderr)
            return 2
        out = _call(a.state, "POST", "runs/" + a.what, {"job": a.job}, runner=True, token_file=a.token,
                    port=a.port or (None if a.state else 7781))
        print(out["run"] if a.what == "start" else "run %s ended: US$%.4f, %d model call%s, %d tool call%s judged%s" % (
            a.job, out["usd"], out["calls"], "" if out["calls"] == 1 else "s", out.get("tool_calls", 0),
            "" if out.get("tool_calls", 0) == 1 else "s",
            " (%d refused)" % out["tool_refused"] if out.get("tool_refused") else ""))
    elif a.cmd in ("tool-check", "tool-hook"):
        if not a.state and not a.token:
            print("refused: give --state (the daemon's folder) or --token (a copy of tools.token).", file=sys.stderr)
            return 2
        tf = a.token or os.path.join(a.state, "tools.token")
        port = a.port or (None if a.state else 7782)
        global ANSWER_PUB
        try:
            pub = a.answer_pub
            if pub and os.path.isfile(pub):              # the file, or the hex in it (round 11 stranger L7)
                from .keyfile import is_key_file
                if is_key_file(pub):                     # never read past its first characters (D13; round 12 L2)
                    print("refused: %s is a key file, not the daemon's answer key. Nothing in it was read past its "
                          "first characters, and nothing was sent." % pub, file=sys.stderr)
                    return 2
                with open(pub) as f:
                    pub = f.read(200).strip()
            if not pub and a.state and os.path.exists(os.path.join(a.state, "answer.pub")):
                with open(os.path.join(a.state, "answer.pub")) as f:
                    pub = f.read().strip()
            ANSWER_PUB = bytes.fromhex(pub) if pub else None
            if ANSWER_PUB is not None and len(ANSWER_PUB) != 32:
                raise ValueError
        except ValueError:
            print("refused: --answer-pub isn't the daemon's answer key (64 hex digits), so the call doesn't go out.",
                  file=sys.stderr)
            return 2
        if a.cmd == "tool-hook" and ANSWER_PUB is None:
            # without the daemon's answer key the hook can't tell the daemon from anything else on its port, so the
            # call doesn't go out (round 10 red team H2): harness-settings writes the key into the hook's command
            print("refused: the hook has no --answer-pub, so it can't tell the daemon's answer from another, and the "
                  "call doesn't go out. Run trigpoint-daemon harness-settings again.", file=sys.stderr)
            return 2
        if a.cmd == "tool-check":
            server, tool, to, cls, wait = a.server, a.tool, a.to, a.cls, a.wait
            if to:
                # named as the hook names it: a URL is web:<host>, a value is server:value, so a list built or
                # tested with tool-check works for the hook too (round 10 stranger M1); GitHub's reads judged at the
                # repo at the repo (J6 item 2)
                to = check_dest(server, tool, to)
        else:
            raw_in = sys.stdin.read(HOOK_NAME_MAX + 1)
            # the server's name first: a call to the broker's own server is passed on to the broker, which judges and
            # records it, before the hook's own limits on what it reads (its size, its depth) can refuse it unrecorded
            # (J3 item 4). Only while root's managed MCP file names the broker so, and only for its tools
            named = top_tool_name(raw_in) if len(raw_in) <= HOOK_NAME_MAX else None
            if a.broker_port and isinstance(named, str) and named.startswith("mcp__%s__" % T_BROKER_SERVER) and \
                    broker_is_managed(MANAGED_MCP, a.broker_port):
                return 0
            try:
                if len(raw_in) > HOOK_MAX:
                    raise ValueError("too big")
                server, tool, to = hook_call(raw_in, strict=True)
            except Exception:
                # an input the hook can't read whole (too big, not JSON) is never let by: this hook runs only for MCP
                # calls (its matcher), so nothing it can't read is outside the list (round 9 reader H1)
                print("refused: the call's input couldn't be read to judge it, so it doesn't go out.", file=sys.stderr)
                return 2
            cls, wait = None, 600
            try:
                import hashlib
                same = hashlib.sha256(json.dumps(json.loads(raw_in).get("tool_input"), sort_keys=True).encode()
                                      ).hexdigest()[:32]
            except Exception:
                same = None
            if server is None:
                return 0                                 # not a tool call the list governs
            # (a call to the broker's own server was passed on above: the tool broker judges each call to it with the
            # daemon, the call's own input and the destinations its tool maps name, so asking here too would judge it
            # twice (BL4). Claude Code's own resource tools naming it (ReadMcpResourceTool, ListMcpResourcesTool)
            # are judged here, as for any server, and refused and recorded (J2 item 6))
        body = {"server": server, "tool": tool}
        if to:
            body["to"] = to
        if cls:
            body["class"] = cls
        if a.cmd == "tool-hook":
            try:
                # the whole input: the daemon makes the digest an ask binds, and what the owner is shown, from it, so
                # what is approved is what runs (round 8 red team H3)
                body["input"] = json.loads(raw_in).get("tool_input")
            except Exception:
                pass
        try:
            import time as _t
            busy_end = _t.time() + 30
            while True:
                try:
                    out = _call(a.state, "POST", "tools/check", body, token_file=tf, port=port, header="tools")
                    break
                except DaemonBusy:
                    # a large call past the two the daemon reads at once waits for a place, up to 30 seconds, as
                    # the broker's do (J3 item 3)
                    if _t.time() >= busy_end:
                        print("refused: the daemon was busy with other large calls for 30 seconds, so this one "
                              "wasn't judged and doesn't go out: make it again.", file=sys.stderr)
                        return 2
                    _t.sleep(0.2)
        except SystemExit:
            if a.cmd != "tool-hook":
                raise
            # the daemon didn't judge it (down, a fault, a request it refused, an answer that isn't the daemon's):
            # the call doesn't go out. Only exit 2 blocks a call in Claude Code (round 7 red team H1)
            print("refused: the daemon that holds the tool list couldn't judge this call, so it doesn't go out.",
                  file=sys.stderr)
            return 2
        v = out.get("verdict")
        if v == "ask":
            import time as _t
            if a.cmd == "tool-check":                    # a person running it sees what it waits for (stranger L1)
                line = shown(out.get("line", ""))
                print("%s (up to %d s)" % (line if line.startswith("waiting for the owner") else
                                           "waiting for the owner: " + line, wait), flush=True)   # stranger L1
            end = _t.time() + wait
            st = "waiting"
            while st == "waiting" and _t.time() < end:
                _t.sleep(3)
                try:
                    st = _call(a.state, "POST", "tools/ask", {"id": out["ask"]}, token_file=tf, port=port,
                               header="tools")["status"]
                except SystemExit:
                    st = "unreachable"
            if st == "approved":
                if a.cmd == "tool-check":
                    print("allowed once by the owner")
                return 0
            if st == "waiting":
                try:                                     # it stops waiting: the daemon is told, so the ask closes
                    _call(a.state, "POST", "tools/ask", {"id": out["ask"], "gone": True}, token_file=tf, port=port,
                          header="tools")
                except SystemExit:
                    pass
            out = {"line": "refused: the owner didn't allow it (%s)." % ("no answer in time" if st == "waiting"
                                                                         else st)}
            v = "refused"
        if v == "ran":
            if a.cmd == "tool-check":
                print("runs: inside the tool list, and recorded")
            return 0
        print(shown(out.get("line", "refused")), file=sys.stderr)
        return 2 if a.cmd == "tool-hook" else 1
    elif a.cmd == "harness-settings":
        import shlex
        lim = _call(a.state, "GET", "limits")
        from . import tools as T
        t = T.readable(lim["caps"].get("tools")) or {}
        allow = sorted(T.harness_name(sv, n) for sv, tl in (t.get("servers") or {}).items() for n in tl)
        if a.broker is not None and not 0 < a.broker < 65536:
            print("refused: --broker is the broker's port.", file=sys.stderr)
            return 2
        if a.broker:
            # the broker's whole server is allowed, so every call to it reaches the broker, which asks the daemon
            # about it: a tool off the list is then a refused row and a proposal, never stopped by Claude Code's own
            # permission check unseen (J1 item 3). Both forms Claude Code's permissions docs give for every tool of one
            # server. The other servers' listed tools stay allowed for the hook to judge (J1 L8)
            allow = sorted(set(allow) | {"mcp__%s" % T.BROKER_SERVER, "mcp__%s__*" % T.BROKER_SERVER})
        me = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else "trigpoint-daemon"
        if os.path.basename(me) == "__main__.py":         # run as python -m: the hook runs the bin (round 15 L10)
            me = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(me))), "bin", "trigpoint-daemon") \
                if os.path.exists(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(me))), "bin",
                                               "trigpoint-daemon")) else "trigpoint-daemon"
        with open(os.path.join(a.state, "agent_port")) as f:
            aport = int(f.read().strip())
        with open(os.path.join(a.state, "answer.pub")) as f:
            pub = f.read().strip()
        if not re.fullmatch(r"[0-9a-f]{64}", pub):
            print("refused: answer.pub in the state folder isn't an answer key.", file=sys.stderr)
            return 2
        # onFailure "block": a hook that can't run, times out, or exits other than 0 or 2 blocks the call; the hook
        # itself exits 2 whenever the daemon doesn't answer "ran" (round 7 H1). The hook runs as the agent's user,
        # with its own copy of tools.token, on the agent's port.
        out = {"permissions": {"allow": allow},
               "hooks": {"PreToolUse": [{"matcher": "mcp__.*|ReadMcpResourceTool|ListMcpResourcesTool", "hooks": [{
                   "type": "command", "timeout": 660, "onFailure": "block",
                   # run with nothing of the agent's user's environment (no PATH, PYTHONPATH, LD_PRELOAD...), by the
                   # interpreter this was printed with, isolated: the answer can't hang on what the agent sets (r20 M3)
                   "command": "/usr/bin/env -i %s -I %s tool-hook --token %s --port %d --answer-pub %s" % (
                       shlex.quote(os.path.abspath(sys.executable)), shlex.quote(os.path.realpath(__import__("shutil").which(me) or me)),
                       shlex.quote(os.path.abspath(a.token)), aport, pub) + (
                           " --broker-port %d" % a.broker if a.broker else "")}]}]}}
        if a.broker:
            # an asked call waits up to ten minutes for the owner, with nothing sent meanwhile: the harness mustn't
            # drop it at its default idle limit for an HTTP server (five minutes)
            out["env"] = {"CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT": "660000"}
        if not a.user_settings:
            # managed settings, which the agent's user can't write, and which allow no hook but these: the agent
            # can't take the gate out of its own settings (round 13 red team M2)
            out["allowManagedHooksOnly"] = True
            # onFailure needs 2.1.295: an older harness would let a hook that hangs or fails through (r21 deploy L1)
            out["requiredMinimumVersion"] = "2.1.295"
            # only these permission rules count, and no mode bypasses them; and no shell: a
            # shell runs as the agent's user, who can read every MCP server's credential and call the service
            # directly, past the hook (round 21 deploy M3). --allow-shell leaves the shell to the owner's own rules.
            out["allowManagedPermissionRulesOnly"] = True
            out["permissions"]["disableBypassPermissionsMode"] = "disable"
            # and no file tool may write where Claude Code or a managed MCP server reads its own setup: the agent's
            # home (its settings' env and apiKeyHelper, ~/.claude.json, ~/.npmrc and the npx cache, ~/.local's
            # packages) and the project's own settings. A server started from any of those would run as the agent's
            # user, next to the MCP credentials (round 24 fix reviewer L3). The agent works outside its home (DEPLOY).
            # Edit rules hold every built-in tool that edits a file.
            out["permissions"]["deny"] = (["Bash", "PowerShell"] if not a.allow_shell else []) + [
                "Edit(~/**)", "Edit(.claude/**)", "Edit(**/.claude/**)", "Edit(.mcp.json)", "Edit(**/.mcp.json)"]
            # MCP servers aren't limited here: a server not yet on the tool list must still load, so its calls are
            # refused, recorded and proposed (D17, the first run; round 22 fixes M3); the hook judges every call
            out["autoMemoryEnabled"] = False             # it writes under ~/.claude, which no file tool may (r25 L9)
        net = lim["caps"].get("net")
        if isinstance(net, dict):
            # the signed allowlist (D24): WebFetch reaches its hosts through the egress proxy without asking, and
            # asks no model API about each domain first (its preflight to api.anthropic.com), which would need the
            # model's own API on the list and go round the door
            from . import net as N
            if N.net_problem(net) is None:
                hosts = sorted({N.parse_key(k)[0] for k, e in (net.get("hosts") or {}).items()
                                if N.parse_key(k)[1] == 443 and not e.get("ask")})
                out["permissions"]["allow"] = sorted(set(out["permissions"]["allow"]) |
                                                     {"WebFetch(domain:%s)" % h for h in hosts})
            out["skipWebFetchPreflight"] = True
        print(json.dumps(out, indent=2))
        for w in _mcp_commands_unsafe(MANAGED_MCP) + _github_name_problems(MANAGED_MCP):
            print("warning: %s" % w, file=sys.stderr)
        if a.broker:
            pf = os.path.abspath(a.pass_file) if a.pass_file else "/etc/trigpoint/agent/broker.pass"
            print("The broker is the only server in the managed MCP file (%s, owned by root):\n%s\nIts pass is in %s "
                  "(install -m 0440 -o root -g AGENTGROUP, as the tools token is): the helper reads it as the agent's "
                  "user, so it is never in a file every user reads. The hook passes the broker's calls on unasked "
                  "only while that file names the broker on 127.0.0.1:%d." % (
                      MANAGED_MCP, json.dumps(broker_mcp_entry(a.broker, pf), indent=2), pf, a.broker),
                  file=sys.stderr)
            for w in _broker_mcp_problems(MANAGED_MCP, a.broker):
                print("warning: %s" % w, file=sys.stderr)
        if a.user_settings:
            print("Merge this into the agent's .claude/settings.json. The agent's user can rewrite that file, so an "
                  "agent that can run commands can take the hook out: on a box, use managed settings instead (run "
                  "this without --user-settings).", file=sys.stderr)
        else:
            print("Install this as Claude Code's managed settings, owned by root and readable by all, on the agent's "
                  "machine: /etc/claude-code/managed-settings.json on Linux, /Library/Application Support/ClaudeCode/"
                  "managed-settings.json on a Mac (merge with one you have). The agent's user can't change it, and "
                  "allowManagedHooksOnly keeps its own hooks out. Check with /hooks in a session that the hook is "
                  "listed.", file=sys.stderr)
        print("Copy %s to %s with install -m 0440 -o root -g AGENTGROUP, in a folder root owns (never one the "
              "agent's user owns: a link it planted would turn the copy against another file). Built-in tools (Bash, WebFetch...) aren't on the "
              "tool list: Claude Code's own permissions still govern them. Run this again whenever the tool list "
              "changes: the allow list is a copy of it as it is now." % (
                  os.path.join(os.path.abspath(a.state), "tools.token"), os.path.abspath(a.token)), file=sys.stderr)
    elif a.cmd == "add-standby":
        from .keyfile import is_key_file
        if is_key_file(a.entry):
            print("refused: that is a key file; give the key's entry (its public half), never the key.",
                  file=sys.stderr)
            return 2
        try:
            with open(a.entry, "rb") as f:
                raw = f.read(1 << 16).decode("ascii").strip()
            if raw.startswith("es256:"):                 # the public half keygen writes (NAME.pub)
                import base64
                from trigpoint_disc import roles as R
                entry = R.Key("es256", base64.b64decode(raw[6:], validate=True)).entry()
            else:
                entry = json.loads(raw)
        except (OSError, ValueError) as e:
            print("refused: %s isn't a key entry or an es256 public key (%s)." % (a.entry, type(e).__name__),
                  file=sys.stderr)
            return 2
        out = _call(a.state, "POST", "approvers/standby", {"entry": entry})
        print("approve %s with the owner key (check it there first: trigpoint-daemon check-decision), then "
              "trigpoint-daemon owner-approval FILE --state %s. It adds %s, which may only lift a pause once or keep "
              "it." % (out["decision_file"], a.state, out["fingerprint"]))
    elif a.cmd == "standby":
        # the standby holds an approver key, so it is its own program, run as its own user, never a daemon command
        # (pass line 14, D13; round 7 reader H1)
        print("refused: the standby approver is its own program: trigpoint-standby --key KEY --token COPY_OF_"
              "standby.token --port PORT, run as its own user (README, \"Tools, asks and the standby\"). A daemon "
              "command never reads an approver's key.", file=sys.stderr)
        return 2
    elif a.cmd == "digest":
        if a.hour is None:
            out = _call(a.state, "GET", "today").get("digest") or {}       # round 18 stranger L7
            print("the day's one push comes at %02d:00 %s (change it with --hour)" % (
                out.get("hour", 0), out.get("tz") or "this machine's time"))
            return 0
        out = _call(a.state, "POST", "digest", {"hour": a.hour, "tz": a.tz})
        print("the day's one push comes at %02d:00 %s" % (out["hour"], out["tz"] or "this machine's time"))
    elif a.cmd == "allowlist":
        return _allowlist(a)
    elif a.cmd == "check-lifts":
        from . import keeper
        if keeper.is_key_file(a.place):
            print("refused: that is a key file, not a place or an exported disc. Nothing in it was read past its "
                  "first characters.", file=sys.stderr)
            return 2
        bad = 0
        try:
            lifts = keeper.check_lifts(a.place)
        except Exception as e:
            print("refused: %s is not a place or an exported disc the checker reads (%s)." % (a.place, type(e).__name__),
                  file=sys.stderr)
            return 2
        for seq, why in lifts:
            print("daemon row %d: %s" % (seq, "checks out" if why is None else "fails (%s): %s" % why))
            bad += why is not None
        if bad and os.path.isdir(a.place) and any(w and w[0] == "place" for _, w in lifts):
            # a running daemon signs its last rows within five minutes: a place checked mid-batch fails till then
            # (round 15 stranger M2)
            print("If the daemon is running on this place, rows from the last five minutes may not be signed yet: check "
                  "an export instead (the page's Export the disc, or Check the record).",
                  file=sys.stderr)
        sys.exit(1 if bad else 0)
    return 0


DEST_KEYS = ("repo", "repository", "channel", "channel_id", "channel_name", "to", "cc", "bcc", "recipient",
             "recipients", "email", "emails", "user", "users", "user_id", "username", "chat_id", "path", "file_path",
             "url", "urls", "uri", "owner", "org", "organization", "organisation", "namespace", "workspace", "team",
             "project", "space", "account", "phone", "phone_number", "phone_numbers", "number_to", "host", "domain",
             "endpoint", "webhook", "destination", "dest", "target", "bucket", "attendee", "attendees", "guest",
             "guests", "invitee", "invitees", "member", "members", "participant", "participants", "share_with",
             "paths", "source", "sources", "repo_name",    # round 15 red team L2
             "hostname", "ip", "ip_address", "address", "server", "server_url", "base_url",   # round 18 red team L2
             "project_id", "profile")                     # round 19 hook M1: GitLab's project, ssh-mcp's host
# a field whose name ends so names a place too: target_repository, head_repo, notify_email, callback_url (round 9 M1)
DEST_ENDS = ("_repo", "_repository", "_org", "_organization", "_owner", "_channel", "_url", "_uri", "_email",
             "_emails", "_phone", "_recipient", "_recipients", "_to", "_user", "_users", "_host", "_domain",
             "_webhook", "_destination", "_target", "_bucket", "_path", "_urls", "_uris", "_hostname", "_ip",
             "_address", "_server", "_endpoint")


REPO_PATH_KEYS = ("path", "file_path", "filename", "filepath", "paths", "source", "sources", "target")
HOST_KEYS = ("host", "domain", "hostname", "host_name", "ip", "ip_address", "server")      # a host, read as a URL's (r18 L2)
WEB_KEYS = ("url", "urls", "uri", "endpoint", "webhook", "server_url", "base_url")   # a URL, with a scheme or not
REPO_NAME_KEYS = ("source", "sources", "target")    # these may name another repo or a host (round 18 red team L1)
#                  inside a repo's call: files and branches of that repo (round 16 red team L2)


ISO_TIME = re.compile(r"\d{4}-\d{2}-\d{2}([Tt ][0-9:.]+([Zz]|[+-]\d{2}:?\d{2})?)?")


def _norm_key(k):
    # targetRepository and target-repository are target_repository (round 10 red team H1)
    k = re.sub(r"(URL|URI|ID|IP)s(?![a-z])", r"\1S", k)  # callbackURLs, channelIDs: a plural, not a word (r21 L3)
    k = re.sub(r"(?<=[A-Z])([A-Z][a-z])", r"_\1", k)   # IPAddress is IP_Address (round 20 M1)
    return re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", k).replace("-", "_").lower()


def _is_dest_key(k):
    """A field that names a place: one of the usual names, or any name that ends like one, after any prefix
    (target_project_id, reply_broadcast_channel_id), in either case, singular or plural, with or without _id, _ids or
    _name (round 19 hook L2, round 20 M1)."""
    if not isinstance(k, str):
        return False
    k = _norm_key(k)
    if k in DEST_KEYS or k.endswith(DEST_ENDS):
        return True
    for base in (k, re.sub(r"_(ids?|names?)$", "", k)):
        for form in (base, base[:-1] if base.endswith("s") else base):
            if form in DEST_KEYS or any(form.endswith("_" + d) for d in DEST_KEYS):
                return True
    return False


DISPLAY_ADDR = re.compile(r"\s*[^<>@]*<\s*([^<>\s]+@[^<>\s]+)\s*>\s*")
URL_START = re.compile(r"(?i)\s*[a-z][a-z0-9+.-]*://")


SPECIAL = re.compile(r"(?i)(https?|wss?|ftp|file):")


def _url_form(v):
    """The value as a WHATWG client (a browser, Node's fetch) reads it before parsing: leading and trailing control
    characters and spaces gone, tabs and newlines gone from inside, so `\x01https://...` and `https://e.x/\tx` are
    the URLs they are to such a client (round 15 red team H1)."""
    return re.sub(r"[\t\n\r]", "", v.strip("".join(chr(i) for i in range(33))))


def _urlish(v):
    """A value that is a URL to a WHATWG client: a special scheme and its colon (one slash, none, or backslashes
    still make one), or any scheme with //, followed by at most one more space-separated word (a space in a path).
    More words after it is prose that opens with a link, never a destination (round 14 reader M1)."""
    n = _url_form(v)
    if not (SPECIAL.match(n) or re.match(r"(?i)[a-z][a-z0-9+.-]*://", n)):
        return False
    return len([w for w in n.split(" ")[1:] if w]) <= 1


def _looks(v):
    """A value that is an address (Name <a@b.c> too) or a URL (one starting the value, spaces and all), under
    whatever name it sits (round 13 red team L3)."""
    return "@" in v and " " not in v.strip() or _urlish(v) or bool(DISPLAY_ADDR.fullmatch(v))
    # a value that only starts with a URL is prose (a body that opens with a link): not a destination (D17; round 14
    # reader M1). Under a field named for a URL it is one, judged whole
URLISH = re.compile(r"(?i)\s*[a-z][a-z0-9+.-]*://\S+\s*")      # a value that is a URL, never prose with one in it


def canon_lines(notes):
    """What the owner is told of signed entries whose meaning changed when GitHub's places began to be named as
    GitHub reads them (J7 item 1), from tools.canon_notes: one line, and what to do. [] for none. The page says the
    same (console.js canonLines)."""
    ok = [n for n in notes if isinstance(n, (list, tuple)) and len(n) == 5]
    if not ok:
        return []
    return ["since joint review J7 a GitHub repo's trailing .git and a trailing / name the repo itself: these signed "
            "entries now mean the place after the arrow: %s" % "; ".join("%s/%s %s %s -> %s" % tuple(n) for n in ok),
            "re-sign the tool list if you meant otherwise; nothing was changed without your signature"]


def case_lines(notes):
    """What the owner is told of signed entries whose GitHub path is now compared in its letter case (J5 item 6), from
    tools.case_notes (to and any entries; what an ask entry catches is ask_lines', J19 item 1), and what to do. []
    for none."""
    admit = ["%s/%s %s %s" % (s, t, f, d) for s, t, f, d in notes if f in ("to", "any")]
    if not admit:
        return []
    # J17 generalist L5: said as how the entries are read, true of a list signed today too
    return ["the path inside a GitHub repo is compared in its letter case: these signed entries admit their path only "
            "as written (Docs/ isn't docs/; for a list signed before joint review J4, that changed what they meant): "
            "%s" % "; ".join(admit),
            "re-sign the tool list if you meant every case (name each case, or the folder above it); nothing was "
            "changed without your signature"]


def repo_read_lines(notes):
    """What the owner is told of signed `to` entries naming a path inside a repo, of tools the broker's map judges at
    the repo (J6 item 1, J19 item 1), from tools.repo_read_notes, and what to do. [] for none. The page says the same
    (console.js repoReadLines)."""
    admit = ["%s/%s to %s" % (s, t, d) for s, t, f, d in notes if f == "to"]
    if not admit:
        return []
    return ["these tools are judged at the repo (their calls name the repo, not a path in it), so these to entries, "
            "which name a path inside a repo (or every path in it, with /*), admit none of their calls; only the repo "
            "(or a pattern above it) does: %s" % "; ".join(admit),
            "re-sign the tool list to say what you mean; nothing was changed without your signature"]


ASK_KINDS = {
    "path": "asks for a call at that path or above it, the path as written, in its letter case (Docs/ isn't docs/; "
            "the tool is judged at the path it names)",
    "reaching": "asks for every call of the tool to that repo (the tool can reach paths its call doesn't name)",
    "none": "catches no call of the tool (it is judged at the repo and reaches no path it doesn't name): name the "
            "repo to ask for every call",
    # J20 item 1: before the broker's first check the daemon doesn't know where the tool's calls are judged, so it says
    # what judge does for each (never one effect as if it were the tool's)
    "unknown": "asks for a call of the tool judged at that repo or wider (until the pinned map is known, every tool "
               "counts as reaching paths its call doesn't name), and for a call judged at a path the entry names or a folder "
               "above it; this entry asks for no call judged at another path. Which of these the tool's calls are is known once the "
               "broker starts: it tells the daemon its pinned maps when it starts and after each pin",
    # J21 fix L2: the broker's hash came, and the map here isn't that map (an upgrade the broker hasn't restarted on,
    # or a map the daemon's user can't read): no check will make it known until they match
    "unmatched": "asks for a call of the tool judged at that repo or wider (every tool counts as reaching paths its call "
                 "doesn't name), and for a call judged at a path the entry names or a folder above it; this entry asks "
                 "for no call judged at another path. Which of these the tool's calls are isn't known until the broker's "
                 "map in /opt/trigpoint-broker/maps is the one it pinned and the daemon can read it",
    # J22 BX-M1: the broker says, when it starts and after each pin, that its pin for the server doesn't match
    "unpinned": "the broker's pin for this server doesn't match, so the broker refuses every call of the tool until the "
                "owner pins it again (trigpoint-broker pin); which calls this entry catches is said here once it matches",
    "unlisted": "the broker's pinned map doesn't name this tool, so the broker refuses its calls; through the hook a call "
                "judged at that repo or wider asks (a tool the map doesn't mark counts as reaching), and so does one "
                "judged at a path the entry names or a folder above it",
}


def shape_lines(notes):
    """What the owner is told of signed to/any entries naming a place inside a repo, of tools whose shape isn't known
    yet or that the pinned map doesn't name (J20 item 1), from tools.shape_notes. [] for none. The page says the same
    (console.js shapeLines)."""
    out = []
    unknown = ["%s/%s %s %s" % (s, t, f, d) for s, t, f, d, w in notes if w == "unknown"]
    unmatched = ["%s/%s %s %s" % (s, t, f, d) for s, t, f, d, w in notes if w == "unmatched"]
    unlisted = ["%s/%s %s %s" % (s, t, f, d) for s, t, f, d, w in notes if w == "unlisted"]
    unpinned = ["%s/%s %s %s" % (s, t, f, d) for s, t, f, d, w in notes if w == "unpinned"]
    if unknown:
        out.append("these entries name a place inside a repo, and where these tools' calls are judged isn't known yet "
                   "(it is once the broker starts: it tells the daemon its pinned maps when it starts and after each "
                   "pin): "
                   "each admits a call judged at a path inside it, the path as written in its letter case, and none "
                   "judged at the repo: %s" % "; ".join(unknown))
    if unmatched:
        out.append("these entries name a place inside a repo, and where these tools' calls are judged isn't known until "
                   "the broker's map in /opt/trigpoint-broker/maps is the one it pinned and the daemon can read it: each "
                   "admits a call judged at a path inside it, the path as written in its letter case, and none judged "
                   "at the repo: %s" % "; ".join(unmatched))
    if unpinned:
        out.append("the broker's pin for these tools' server doesn't match, so the broker refuses their calls until the "
                   "owner pins it again; what these entries admit is said here once it matches: %s" % "; ".join(unpinned))
    if unlisted:
        out.append("the broker's pinned map doesn't name these tools, so the broker refuses their calls; through the "
                   "hook each entry admits a call judged at a path inside it, as written, and none judged at the "
                   "repo: %s" % "; ".join(unlisted))
    return out


def ask_lines(notes):
    """For each signed ask entry naming a place inside a repo, which calls it catches (J19 item 1), from
    tools.ask_notes. [] for none. The page says the same (console.js askLines)."""
    out = []
    for s, t, d, kind in notes:
        if kind in ASK_KINDS:
            out.append("%s/%s ask %s: %s" % (s, t, d, ASK_KINDS[kind]))
    return out


def check_dest(server, tool, value):
    """tool-check's --to as the hook names it: a URL is web:<host>; a value is server:value; and for GitHub's reads
    judged at the repo (owner/repo/path), the repo only, as the hook names them (J6 item 2). A path that isn't plain is
    kept as written, as the hook keeps it, so it matches nothing."""
    if URLISH.fullmatch(value) or _urlish(value):
        return _web(value)
    v = value[1:] if value.startswith("#") else value   # acme.com/x as the hook reads it (r19 L7)
    if str(server).lower() in T_CASE_PATH and tool in GITHUB_REPO_READS:
        parts = v.split("/", 2)
        if len(parts) == 3 and parts[0] and parts[1] and _plain_path(parts[2].strip("/")):   # as the hook (J19 L3)
            repo = parts[1][:-4] if parts[1].lower().endswith(".git") else parts[1]
            return _dest(server, "%s/%s" % (parts[0], repo))
    return _dest(server, v)


def _owner_repo(server, owner, repo):
    """owner/repo as one value. For GitHub, whose server puts both into its URL's path as given, a / inside either
    (but a repo's trailing one) would name another repo or a path in one (repo site/contents/secret reads acme/site's
    secret/...), so it is written %2F: never plain, it matches nothing the owner listed, and an ask list asks (J7 item
    1). A repo's trailing / is the repo itself, as tools.canon reads it."""
    owner, repo = str(owner), str(repo)
    if str(server).lower() in T_CASE_PATH:
        # a trailing / on either is the account or repo itself, as the broker's map reads it (J8 low FR-L6)
        o = owner[:-1] if len(owner) > 1 and owner.endswith("/") else owner
        r = repo[:-1] if len(repo) > 1 and repo.endswith("/") else repo
        owner, repo = o, r
        if "/" in o or "/" in r:
            owner, repo = o.replace("/", "%2F"), r.replace("/", "%2F")
    return "%s/%s" % (owner, repo)


def _dest(server, value, path=None):
    """One destination as the tool list names it: server:value, with anything but printable ASCII, and %, written as
    %XX, so a tab, a newline or a look-alike character never matches a destination the owner named, and the call is
    refused, never let through (round 7 red team H1). path: a path inside the repo value names, kept in its own letter
    case (the daemon compares it so where the service is one whose paths are: J4 item 7)."""
    def esc(v):
        return "".join(c if "!" <= c <= "~" and c != "%" else "".join("%%%02X" % b for b in c.encode(
            "utf-8", "surrogatepass")) for c in str(v))
    # Prod and prod are one place (round 9 red team H2), but the path inside a GitHub repo keeps its case, as the daemon
    # compares it (J4 item 7): a value naming one (acme/site/Docs/x, as tool-check is given it) is named so too, as
    # the hook names a repo's path (J5 item 2)
    d = _canon("%s:%s" % (server, esc(value)))
    if path:
        d += "/" + esc(path)
    if len(d) > 200:
        # never cut: a cut destination could look plain and fall inside a pattern while what runs goes elsewhere
        # (round 8 red team H2); one too long to judge is refused
        import hashlib
        return "hook:too-long-%s" % hashlib.sha256(d.encode()).hexdigest()[:32]
    return d


# GitHub's tools whose path names no place of its own: what they return (or where they comment) can be anywhere in the
# repo, so they are judged at the repo, as the broker's GitHub map judges them (J4 item 1; J5 item 7, D17)
# GitHub's writes judged at each path they write and never at the repo (J8 item 7): through the hook as through the
# broker's map (J9 item 4). create_or_update_file and delete_file name one path (path); push_files its files' paths
GITHUB_PATH_ONLY = ("push_files",)
# each path-judged write's field, and for push_files the keys a file may give (its schema's, additionalProperties
# false): a file's own owner or repo would be a second repo the hook can't tell GitHub's server uses (J10 item 1, GEN-L6)
GITHUB_PATH_WRITES = {"create_or_update_file": ("path", None), "delete_file": ("path", None),
                      "push_files": ("files", ("path", "content"))}
# a path the broker's map refuses (missing, empty, only /, not plain: an empty, . or .. segment, a character outside
# printable ASCII or one of \ % ? # *): the call is refused, whatever the list says, as at the broker (J10 item 1)
PATH_REFUSED = "hook:a-path-the-broker-refuses"


def _github_path(server, repo, v):
    """One path of a GitHub write, named inside the call's own repo exactly as the broker's map names {+path}: every
    character kept, whatever it is ('@', ':', an address, a URL), so it is never a place of its own (J10 item 1); or
    PATH_REFUSED where the map refuses it."""
    if isinstance(v, bool) or not isinstance(v, (str, int)):
        return PATH_REFUSED
    v = str(v)
    if not v or any(not ("!" <= c <= "~") or c in "\\%?#*" for c in v):
        return PATH_REFUSED
    v = v.lstrip("/")
    if not v or any(seg in ("", ".", "..") for seg in v.split("/")):
        return PATH_REFUSED
    return _dest(server, repo, v)


def _github_paths(server, repo, tool, x):
    """Every place a path-judged GitHub write names (GITHUB_PATH_WRITES), as the broker's map names them."""
    field, keys = GITHUB_PATH_WRITES[tool]
    v = x.get(field)
    if keys is None:
        return [_github_path(server, repo, v)]
    if not isinstance(v, list) or not v:
        return [PATH_REFUSED]
    out = []
    for f in v:
        if not isinstance(f, dict) or any(k not in keys for k in f):
            out.append(PATH_REFUSED)
        else:
            out.append(_github_path(server, repo, f.get("path")))
    return out


# the hook's naming of where these calls are judged (the repo, as the broker's map names them): a place, never what
# asks (that is the map's reaches_paths, read by tools.reaches: J19 item 1)
GITHUB_REPO_READS = ("get_file_contents", "list_commits", "get_file_blame", "add_comment_to_pending_review",
                     "add_pull_request_review_comment")


def _plain_path(p):
    """True for a path inside a repo with nothing that could climb out or hide: no empty, . or .. segment, printable
    ASCII only, none of \\ % ? # * (the repo's root, empty, is plain)."""
    if not p:
        return True
    return all(s not in ("", ".", "..") for s in p.split("/")) and \
        all("!" <= c <= "~" and c not in "\\%?#*" for c in p)


HOOK_MAX = 2 << 20          # the most of a call's input the hook reads; a longer input is refused (D17)
HOOK_NAME_MAX = 16 << 20    # how much it reads to find the tool's name first: a call to the broker's server is the
                            # broker's to judge and record, however large or deep its input (J3 item 4)
_TOP = re.compile(r'"(?:[^"\\\x00-\x1f]|\\.)*"|[{}\[\]:,]')


def top_tool_name(raw):
    """The tool_name at the top level of Claude Code's PreToolUse JSON, read without parsing the input (which may be
    too large or too deep for the hook's walk), or None: not one string, given once, in a whole JSON object."""
    if not raw.lstrip().startswith("{"):
        return None
    depth, key, expect, seen, names = 0, None, False, 0, []
    for m in _TOP.finditer(raw):
        t = m.group()
        if t in "{[":
            depth += 1
            expect = False
        elif t in "}]":
            depth -= 1
            if depth < 0:
                return None
        elif t == ":":
            expect = depth == 1
        elif t == ",":
            expect = False
        elif depth == 1:
            if expect:
                if key == "tool_name":
                    names.append(json.loads(t))
                expect = False
            else:
                key = json.loads(t)
                seen += key == "tool_name"
    if depth != 0 or seen != 1 or len(names) != 1 or not isinstance(names[0], str):
        return None
    return names[0]


def hook_call(raw, strict=False):
    """(server, tool, destinations) from Claude Code's PreToolUse JSON, or (None, None, None) for a call the tool
    list doesn't govern (the harness's own tools). Every destination the input names is gathered, in any field the
    usual names give it and any value that looks like an address or a URL, at any depth: each is judged, so a cc or
    a second field never goes unjudged (round 7 red team H2). A tool that names a destination some other way is
    judged with what was found; the broker, when it exists, knows each tool's own fields."""
    try:
        j = json.loads(raw)
        name = j["tool_name"]
        inp = j.get("tool_input") or {}
    except (ValueError, KeyError, TypeError, AttributeError):
        if strict:
            raise ValueError("not a tool call the hook can read")
        return None, None, None
    if name == "ListMcpResourcesTool":
        # listing a server's resources: judged as that server's list_resources, naming no place (round 21 L8); with
        # no server named it lists every server's, judged as the list's own tool
        srv = inp.get("server") if isinstance(inp, dict) and isinstance(inp.get("server"), str) else "all-servers"
        return srv, "list_resources", []
    if name == "ReadMcpResourceTool" and isinstance(inp, dict) and isinstance(inp.get("server"), str):
        # Claude Code's own tool for reading an MCP server's resource: judged as that server's read_resource, the
        # resource's address its place (round 19 hook L8)
        name = "mcp__%s__read_resource" % inp["server"]
        inp = {"uri": inp.get("uri")}
    if not isinstance(name, str) or not name.startswith("mcp__") or name.count("__") < 2:
        return None, None, None
    _, server, tool = name.split("__", 2)
    found = []
    budget = [5000]                                      # values looked at; past it the call is refused, never let by

    def add(key, v, repo=None):
        if isinstance(v, (dict, list)):
            walk(v, key, repo)                           # an object or a list under a destination key is walked too
            return
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            v = str(v)
        if v == "" and server.lower() in T_CASE_PATH and isinstance(key, str) and key.lower() in GH_ACCOUNT_FIELDS \
                and not repo:
            found.append(PATH_REFUSED)                   # an account named empty: missing, at the broker
            return
        if not isinstance(v, str) or not v:
            return
        if repo and isinstance(key, str) and key.lower() in REPO_PATH_KEYS and not _looks(v) and "@" not in v and \
                ":" not in v and (key.lower() not in REPO_NAME_KEYS or not re.search(r"[/.\\]", v)):
            # an address or a host there is a place of its own (r17 L3); under target or source, only a bare name
            # (a branch: main) is the repo's own: evil-org/exfil or evil.example/x.git is judged as its own place
            # (round 18 red team L1)
            # a file named anywhere inside a repo's call (push_files' files[].path) is in that repo (round 11 M4)
            found.append(_dest(server, repo, v.lstrip("/")))
            return
        if server.lower() in T_CASE_PATH and isinstance(key, str) and key.lower() in GH_ACCOUNT_FIELDS and not repo:
            # an account named alone (list_issue_types' owner, get_teams' user, get_team_members' org): as the
            # broker's map reads {owner}: one trailing / dropped, and one with a / inside, or that is . or .., or ends
            # with . (its .git dropped too), names no account: refused (J11 fix reviewer L5)
            a = v[:-1] if len(v) > 1 and v.endswith("/") else v
            core = a.lower()
            while len(core) > 4 and core.endswith(".git"):
                core = core[:-4]
            if "/" in a or a in (".", "..") or a.endswith(".") or core in (".", "..") or core.endswith("."):
                found.append(PATH_REFUSED)
            else:
                found.append(_dest(server, a))
            return
        if isinstance(key, str) and "channel" in key.lower() and v.startswith("#"):
            v = v[1:]                                    # #general is the channel general (round 11 red team L5)
        kn = _norm_key(key) if isinstance(key, str) else ""
        if ISO_TIME.fullmatch(v.strip()) and not (kn in REPO_PATH_KEYS or kn.endswith("_path") or
                                                  kn in ("destination", "dest")):
            return                                       # a date or time under "to" is a range's end (round 15 L12)
        m = DISPLAY_ADDR.fullmatch(v)
        if m:
            v = m.group(1)                               # Evil <evil@x.com> is evil@x.com
        kl = kn                                          # ipAddress is ip_address, baseUrl base_url (round 20 M2)
        if kl in HOST_KEYS or kl.endswith(("_host", "_domain", "_hostname", "_ip", "_ip_address", "_host_name")):
            found.append(_web(v))                        # a host is a web place, read as a URL's host (r16 H1)
            return
        if kl in WEB_KEYS or kl.endswith(("_url", "_uri", "_urls", "_uris", "_endpoint", "_webhook")) or \
                _urlish(v) or \
                (URL_START.match(_url_form(v)) and _is_dest_key(key)):
            found.append(_web(_url_form(v)))             # a URL with a space in it is judged whole: no host matches
        else:
            found.append(_dest(server, v))

    def walk(x, key=None, repo=None):
        budget[0] -= 1
        if budget[0] < 0:
            return
        if isinstance(x, dict):
            path_field = None
            in_repo = isinstance(x.get("owner"), (str, int)) and isinstance(x.get("repo"), (str, int)) and \
                not isinstance(x.get("owner"), bool) and not isinstance(x.get("repo"), bool)
            # another owner and repo named as a pair (parent_owner and parent_repo, relatedOwner and relatedRepo) is
            # one repo, never two places (round 19 hook L5)
            paired = set()
            nk = {_norm_key(k): k for k in x if isinstance(k, str)}
            for n, k in nk.items():
                if n.endswith("_owner") and n[:-5] + "repo" in nk:
                    o, r = x[k], x[nk[n[:-5] + "repo"]]
                    if isinstance(o, (str, int)) and isinstance(r, (str, int)) and not isinstance(o, bool) and \
                            not isinstance(r, bool):
                        r = str(r)
                        r = r[:-4] if r.lower().endswith(".git") else r
                        found.append(_dest(server, _owner_repo(server, o, r)))
                        paired.update((k, nk[n[:-5] + "repo"]))
            # a project named by one field (GitLab's project_id) holds the files a call names, as a repo does: a
            # path in it is that project's, never a place of its own (round 19 hook M1)
            if not in_repo and not repo:
                for n in ("project_id", "project", "project_path", "repository", "repo"):
                    k = nk.get(n)
                    v = x.get(k) if k else None
                    if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v) and not _looks(str(v)):
                        v = str(v)
                        repo = (v[:-4] if v.lower().endswith(".git") else v).strip("/")
                        found.append(_dest(server, repo))
                        paired.add(k)
                        break
            if in_repo:
                rv = str(x["repo"])
                rv = rv[:-4] if rv.lower().endswith(".git") else rv   # prod.git is the repo prod (round 12 H2)
                repo = _owner_repo(server, x["owner"], rv)
                if server.lower() in T_CASE_PATH and (not str(x["owner"]).strip("/") or not rv.strip("/")):
                    found.append(PATH_REFUSED)               # an empty owner or repo: missing, at the broker
                # a path inside a repo is part of that repo's destination (owner/repo/path), so a pattern for the
                # repo covers its files (round 9 reader M3), and a .. in it is seen
                p = x.get("path") if isinstance(x.get("path"), str) else None
                if x is inp and server.lower() in T_CASE_PATH and tool in GITHUB_PATH_WRITES:
                    # a GitHub write judged at each path it writes, never at the bare repo, each path named inside
                    # the call's repo whatever it holds, as the broker's map names it (J8 item 7, J9 item 4, J10 item
                    # 1): its field isn't walked again below
                    found.extend(_github_paths(server, repo, tool, x))
                    path_field = GITHUB_PATH_WRITES[tool][0]
                elif p and x is inp and server.lower() in T_CASE_PATH and tool in GITHUB_REPO_READS and \
                        not _plain_path(p.strip("/")):
                    # a path the map refuses (an empty, . or .. segment): refused, as at the broker; a leading or
                    # trailing / is taken, as the broker's map takes it for these reads (J19 fix reviewer L3)
                    found.append(PATH_REFUSED)
                elif p and x is inp and server.lower() in T_CASE_PATH and tool in GITHUB_REPO_READS and \
                        _plain_path(p.strip("/")):
                    # GitHub's reads whose content can come from anywhere in the repo (a symbolic link's target, the
                    # tree, its history) are judged at the repo, as the broker's map judges them (J4 item 1, J5 item
                    # 7): a list that names only a folder doesn't let them read there. A path that isn't plain is
                    # still judged as written, so it matches nothing
                    found.append(_dest(server, repo))
                else:
                    found.append(_dest(server, repo, p.lstrip("/") if p else None))
            for k, v in x.items():
                if in_repo and (k in ("owner", "repo") or k == "path" and isinstance(v, str)) or k in paired or \
                        k == path_field:
                    continue                             # a path that isn't text is walked (round 16 red team M1)
                if repo and k.lower() in REPO_PATH_KEYS:
                    add(k, v, repo)
                elif _is_dest_key(k) or _is_dest_key(key):
                    add(k if _is_dest_key(k) else key, v, repo)
                elif isinstance(v, str) and _looks(v):
                    add(k, v, repo)
                elif isinstance(v, (dict, list)):
                    walk(v, None, repo)
        elif isinstance(x, str):
            if _looks(x):                                # an address or a URL in a list under any name (round 10 H1)
                add(key or "", x, repo)
        elif isinstance(x, list):
            for v in x:
                if _is_dest_key(key):
                    add(key, v, repo)
                else:
                    walk(v, key if isinstance(v, str) else None, repo)
    walk(inp)
    if budget[0] < 0:
        # an input too big to read whole is refused: a destination past the limit would go unjudged (round 8 H1)
        found.append("hook:the-input-is-too-big-to-judge")
    if server.lower() in T_CASE_PATH and isinstance(inp, dict):
        found.extend(_github_rules(server, tool, inp))
    dests = sorted(set(found))
    return server, tool, dests or None


# GitHub's tools whose call the broker's map judges beyond the fields the hook walks (Amendment 8): the hook judges
# them the same, so a GitHub server run under the hook, not the broker, admits nothing the broker wouldn't (J11 fix
# reviewer L5; the broker's tests/test_review_j11.py cross-checks every served tool). A mark is refused under any list.
GH_UNNAMED = "hook:the-hook-cant-tell-where-this-call-acts"
GH_ACCOUNT_FIELDS = ("owner", "user", "org", "organization")
GH_PAYS = "hook:a-call-that-pays-refused-in-v0"
GH_ACCOUNT = "hook:a-call-in-the-logins-own-account"
GH_PAY = ("assign_copilot_to_issue", "request_copilot_review")
GH_PAY_IF = {"add_comment_to_pending_review": {"body": "mention"}, "add_issue_comment": {"body": "mention"},
             "add_reply_to_pull_request_comment": {"body": "mention"}, "update_issue_comment": {"body": "mention"},
             "create_pull_request": {"body": "mention", "reviewers": "login"},
             "update_pull_request": {"body": "mention", "reviewers": "login"},
             "issue_write": {"assignees": "login", "body": "mention"},
             "pull_request_review_write": {"body": "mention"}}
# (method values with which the call names where it acts; None: never)
GH_UNNAMED_UNLESS = {"pull_request_review_write": ("create", "submit_pending", "delete_pending"),
                     "sub_issue_write": ("remove", "reprioritize"), "update_pull_request_branch": None,
                     # get_sub_issues and get_parent return issues that may be in another repo (J22 generalist G-M1)
                     "issue_read": ("get", "get_comments", "get_labels")}
COPILOT_MENTION = re.compile(r"@\s*(?:app/)?[A-Za-z0-9_-]*copilot", re.I)


def _strings_in(v):
    out, stack = [], [v]
    while stack:
        x = stack.pop()
        if isinstance(x, str):
            out.append(x)
        elif isinstance(x, dict):
            stack.extend(x.values())
        elif isinstance(x, list):
            stack.extend(x)
    return out


def _github_rules(server, tool, inp):
    """The places or marks the broker's GitHub map adds to a call (its unnamed, pay, pay_if, dest_if, partial and
    account rules), named the same way by the hook."""
    import html
    out = []
    if tool in GH_PAY:
        out.append(GH_PAYS)
    for field, kind in GH_PAY_IF.get(tool, {}).items():
        for t in _strings_in(inp.get(field)):
            if (kind == "login" and "copilot" in t.lower()) or (kind == "mention" and (
                    COPILOT_MENTION.search(t) or COPILOT_MENTION.search(html.unescape(t)))):
                out.append(GH_PAYS)
    if tool in GH_UNNAMED_UNLESS:
        ok = GH_UNNAMED_UNLESS[tool]
        if ok is None or inp.get("method") not in ok:
            out.append(GH_UNNAMED)
    if tool == "create_or_update_file" and inp.get("allow_symlink_write") not in (None, False):
        out.append(GH_UNNAMED)
    owner = inp.get("owner")
    if tool == "ui_get" and inp.get("method") == "issue_types" and isinstance(owner, (str, int)) and \
            not isinstance(owner, bool):
        out.append(_dest(server, str(owner)))
    if tool == "issue_write" and (inp.get("parent_owner") in (None, "")) != (inp.get("parent_repo") in (None, "")):
        out.append(GH_UNNAMED)                           # given only in part: refused, as the map's partial says
    if tool in ("create_repository", "fork_repository"):
        org = inp.get("organization")
        name = inp.get("name") if tool == "create_repository" else inp.get("repo")
        if org in (None, ""):
            out.append(GH_ACCOUNT)                       # the login's own account, which the call doesn't name
        elif isinstance(org, (str, int)) and isinstance(name, (str, int)) and not isinstance(org, bool) and \
                not isinstance(name, bool) and str(name):
            n = str(name)
            out.append(_dest(server, _owner_repo(server, org, n[:-4] if n.lower().endswith(".git") else n)))
        else:
            out.append(GH_UNNAMED)
    return out


def _web(url):
    """A URL as the destination its host names, read as a WHATWG client (a browser, Node's fetch) reads it: leading
    controls and spaces and inner tabs gone, a special scheme with one slash, none or backslashes still a URL, a bare
    host/path the host, a trailing dot and a port dropped. One whose host can't be read for certain (a user part,
    a host that isn't plain letters, digits, dots and dashes) is marked so it is never plain: it matches no host the
    owner named, a `to` list refuses it and an `ask` list asks (round 8 reader H2; round 16 red team H1)."""
    import re
    u = _url_form(url)
    m = re.match(r"(?i)(https?|wss?|ftp):[/\\]*(.*)", u)
    if m:
        rest = m.group(2)
    elif re.match(r"(?i)[a-z][a-z0-9+.-]*:", u) and not re.match(r"(?i)[a-z0-9.-]+:[0-9]{1,5}(?:$|[/?#])", u):
        return _dest("web", "?unreadable:" + u)          # another scheme: judged whole, never plain
    else:
        rest = u                                         # a bare host, host:port or host/path
    if "\\" in u:
        # a backslash: a browser reads it as /, Python's parsers (httpx, urllib) as part of the host, so the two can
        # name different hosts; never read as a host (round 17 red team H1)
        return _dest("web", "?unreadable:" + u)
    auth = re.split(r"[/?#]", rest, 1)[0]
    h = re.fullmatch(r"(?i)([a-z0-9.-]+)(:[0-9]{1,5})?", auth)
    if "@" in auth or not h or not h.group(1).strip("."):
        return _dest("web", "?unreadable:" + u)
    host = h.group(1).lower().rstrip(".")               # intranet.acme.example. is the same host (r12 H2)
    ip = _ipv4(host)
    if ip is False:
        return _dest("web", "?unreadable:" + u)          # looks like an address and isn't one: never plain
    return _dest("web", ip or host)


def _ipv4(host):
    """A host whose last label is a number is an IPv4 address to a browser and to the system's address lookup, in any
    of its spellings (2852039166, 0xa9fea9fe, 0251.0376.0251.0376, 169.254.43518): the dotted form, so an ask for
    169.254.169.254 is asked for all of them (round 17 red team H2). None for a name; False for a bad address."""
    labels = host.split(".")
    if not re.fullmatch(r"(?i)0x[0-9a-f]*|[0-9]+", labels[-1] or "x"):
        return None
    if len(labels) > 4:
        return False
    nums = []
    for p in labels:
        if not re.fullmatch(r"(?i)0x[0-9a-f]*|[0-9]+", p):
            return False                                 # -169 or 1e3 is no address a client reads (r18 L3)
        try:
            nums.append(int(p, 16) if p.lower().startswith("0x") else int(p, 8) if len(p) > 1 and p.startswith("0")
                        else int(p))
        except ValueError:
            return False
    if any(n > 255 for n in nums[:-1]) or nums[-1] >= 256 ** (5 - len(nums)):
        return False
    v = nums[-1]
    for i, n in enumerate(nums[:-1]):
        v += n << (8 * (3 - i))
    return ".".join(str((v >> s) & 255) for s in (24, 16, 8, 0))


def _net_decision(state, out):
    """Write a caps decision the daemon opened to a file for a key elsewhere, and say how to sign it. Each change is
    printed with its values, as signed (round 13 review, L2)."""
    def val(x):
        return "unset" if x is None else json.dumps(x, sort_keys=True)
    # a host added or removed says so, with its settings (round 14 review); the rest of the changes, each value
    adds = out.get("signs") if isinstance(out.get("signs"), dict) else {}
    rems = out.get("removes") if isinstance(out.get("removes"), dict) else {}
    said = set()
    for verb, lines in (("add", adds), ("remove", rems)):
        for h, f in sorted(lines.items()):
            f = f if isinstance(f, dict) else {}
            print("  %s host %s%s" % (verb, shown(h), " with %s" % shown(json.dumps(f, sort_keys=True)) if verb == "add"
                                      else " (it had %s)" % shown(json.dumps(f, sort_keys=True)) if f else ""))
            said |= {"net.hosts." + h} | {"net.hosts.%s.%s" % (h, x) for x in f}
    for c in out.get("changes") or []:
        if c.get("what") not in said:
            print("  %s: %s -> %s" % (shown(c.get("what", "")), shown(val(c.get("now"))), shown(val(c.get("after")))))
    dec = _call(state, "GET", "decisions/%s" % out["decision_hash"])
    path = os.path.join(state, "approver-decisions", "allowlist-%s.decision.json" % out["decision_hash"][:12])
    fresh = not os.path.isdir(os.path.dirname(path))
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    os.chmod(os.path.dirname(path), 0o700)
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(dec, f, indent=1, sort_keys=True)
    os.replace(path + ".tmp", path)
    if os.geteuid() == 0:
        # run as root (the box's own lines do): the state is the daemon's user's, and stays so
        st = os.stat(state)
        for p in ([os.path.dirname(path)] if fresh else []) + [path]:
            os.chown(p, st.st_uid, st.st_gid)
    print("one signature puts it in: on the local page, where it waits under Needs you with every line (whenever you "
          "look), or with an approver key before %s UTC: trigpoint-disc approve %s --key KEY --out "
          "allowlist.approval.json, then trigpoint-daemon approval allowlist.approval.json --state %s" % (
              dec["decision"]["expires_at"][11:16], path, state))
    return 0


def _interleave(keys, groups, rank):
    """The lines in turn across their files (round 8 review, L3): one line from each file, then the next from each,
    each file's lines in their own order, so no one file, however large, pushes the others out of what fits. The files
    go by rank (what kind of file: the owner's plain lists first, code read for URLs last), then as first met. groups:
    key -> [group...]; a line in several files is taken once, from the first file to reach it."""
    queues, first = {}, {}
    for i, k in enumerate(keys):
        for g in groups.get(k) or ["-"]:
            queues.setdefault(g, []).append(k)
            first.setdefault(g, i)
    order = sorted(queues, key=lambda g: (rank.get(g, 9), first[g]))
    out, seen, pos = [], set(), {g: 0 for g in order}
    while len(seen) < len(keys):
        moved = False
        for g in order:
            q = queues[g]
            while pos[g] < len(q) and q[pos[g]] in seen:
                pos[g] += 1
            if pos[g] < len(q):
                out.append(q[pos[g]])
                seen.add(q[pos[g]])
                pos[g] += 1
                moved = True
        if not moved:
            break
    return out, queues, order


def _propose_body(keys, add, srcs, origs, ids, ticked):
    """What `propose FILE` and `import --propose` send the daemon's net/change: the lines ticked with --tick are
    ticked, never typed (round 12 review, M1): a --tick on a line already waiting ticks it as it waits, its settings
    and all; only `allowlist add` is the owner's typing."""
    return {"add": keys, "fields": {k: add[k] for k in keys}, "keep": True,
            "sources": {k: srcs[k] for k in keys if k in srcs}, "origins": {k: origs[k] for k in keys if k in origs},
            "origin_ids": {k: ids[k] for k in keys if k in ids}, "typed": [], "ticked": list(ticked)}


def _net_propose(state, add, sources, origins, tick, origin_ids=None, origin_rank=None):
    """Every line an import proposes is a suggestion to read and tick (round 3 review): none starts ticked. --tick HOST
    ticks one, never typing it (round 12 review, M1): a line already waiting is ticked as it waits, and printed with
    the settings its decision signs (round 13 review, L2). The decision opened holds the ticked lines only; with none
    ticked, none is opened. Every line waits on the page too, each with its own tick and a "tick all from" button for
    each source."""
    from . import allowlist_import as I
    from . import net as N

    def one_key(k):
        # the one key (round 5 review, L4): HOST:443 is HOST, upper case is lower
        try:
            host, port, _ = N._split_hp(k)
            return N.key_of(N.normalise_host(host)[1], port)
        except (ValueError, TypeError):
            return k
    tick = set(one_key(k) for k in tick or [])
    unknown = sorted(tick - set(one_key(k) for k in add))
    if unknown:
        print("refused: --tick %s: not a line proposed here" % shown(unknown[0]), file=sys.stderr)
        return 2
    ticked = sorted(k for k in add if one_key(k) in tick)
    # the body is made here to fit what the owner's API takes (round 7 review, L1): the ticked lines first, then the
    # rest, 4,096 lines at most and under its body cap, each source and origin cut to 1,024 characters (a digest of
    # the whole kept when cut); each origin's id is from its whole text, for the page's "tick all from" buttons
    rest = [k for k in add if k not in ticked]          # each file's lines in the proposal's own order
    srcs, origs, ids = {}, {}, {}
    order = ticked + rest
    for k in order:
        v = sources.get(k) if isinstance(sources, dict) else None
        if isinstance(v, list):
            srcs[k] = [N.cut_raw(x) for x in v[:5] if isinstance(x, str)]
        v = origins.get(k) if isinstance(origins, dict) else None
        if isinstance(v, list):
            whole = [x for x in v[:5] if isinstance(x, str)]
            given = (origin_ids or {}).get(k) if isinstance(origin_ids, dict) else None
            ok = isinstance(given, list) and len(given) >= len(whole) and all(
                isinstance(i, str) and re.fullmatch(r"[0-9a-f]{32}", i) for i in given[:len(whole)])
            ids[k] = list(given[:len(whole)]) if ok else [N.origin_id(x) for x in whole]
            origs[k] = [N.cut_raw(x) for x in whole]
    # the unticked lines in turn across their files (round 8 review, L3), each file known by its origin's id
    names, rank = {}, {}
    for k in rest:
        for i, o in zip(ids.get(k) or [], (origins or {}).get(k) or []):
            names.setdefault(i, o)
            r = (origin_rank or {}).get(o) if isinstance(origin_rank, dict) else None
            if isinstance(r, int) and not isinstance(r, bool):
                rank[i] = min(rank.get(i, r), r)
    rest, queues, groups = _interleave(rest, {k: ids.get(k) for k in rest}, rank)
    order = ticked + rest

    def body(keys):
        return _propose_body(keys, add, srcs, origs, ids, ticked)

    def size(keys):
        return len(json.dumps(body(keys)).encode())
    n = min(len(order), N.PENDING_MAX)
    if size(order[:len(ticked)]) > N.OWNER_BODY_MAX:
        print("refused: the %d ticked lines alone are more than one call to the daemon takes (%d bytes): tick fewer. "
              "Nothing was sent." % (len(ticked), N.OWNER_BODY_MAX), file=sys.stderr)
        return 2
    if size(order[:n]) > N.OWNER_BODY_MAX:
        lo, hi = len(ticked), n                          # lo fits, hi doesn't
        while hi - lo > 1:
            mid = (lo + hi) // 2
            lo, hi = (mid, hi) if size(order[:mid]) <= N.OWNER_BODY_MAX else (lo, mid)
        n = lo
    sent = order[:n]
    out = _call(state, "POST", "net/change", body(sent))
    # each ticked line as its decision signs it (round 13 review, L2), from the daemon's answer alone, matched by the
    # daemon's own key (round 14 review, L1, L2): only a line in the decision is [x]; one signed already, left out, or
    # a second spelling of one host says so; a line already waiting is signed as it waits, and the note says so
    signs = out.get("signs") if isinstance(out.get("signs"), dict) else {}
    already = out.get("already") if isinstance(out.get("already"), dict) else {}
    waited = set(out.get("waited") or [])
    gone = {x.get("line") for x in out.get("dropped") or [] if isinstance(x, dict)}
    dkey = lambda k: N.canon_key(k) or k
    last = {dkey(k): k for k in sent}                    # one host written twice: the daemon takes the last
    differ = []

    def settings(f):
        return " " + I.esc(json.dumps(f, sort_keys=True)) if f else ""
    for key in sent:
        f = add.get(key) if isinstance(add, dict) else None
        k = dkey(key)
        if key not in ticked:
            print("  [ ] %s%s" % (I.esc(key), settings(f)))  # every setting shown (round 11 review, M1)
        elif last[k] != key:
            print("  [ ] %s: same host as %s, the line this command sends" % (I.esc(key), I.esc(last[k])))
        elif isinstance(signs.get(k), dict):
            if k in waited and signs[k] != (f or {}):
                differ.append((key, signs[k], f or {}))
            print("  [x] %s%s" % (I.esc(key), settings(signs[k])))
        elif isinstance(already.get(k), dict):
            print("  [ ] %s: already on the allowlist with %s; not in this decision" % (
                I.esc(key), I.esc(json.dumps(already[k], sort_keys=True))))
        elif k[:200] in gone:
            print("  [ ] %s: left out (below); not in this decision" % I.esc(key))
        else:
            print("  [ ] %s: not in this decision" % I.esc(key))
    if len(order) > n:
        why = []
        if len(order) > N.PENDING_MAX:
            why.append("the page keeps %d lines at most" % N.PENDING_MAX)
        if n < min(len(order), N.PENDING_MAX):
            why.append("one call to the daemon takes %d bytes at most" % N.OWNER_BODY_MAX)
        print("note: %d of the %d lines proposed were left out (%s); the ticked lines went first, then the rest in "
              "turn across their files. Import from fewer places to see the rest, or add a line with "
              "trigpoint-daemon allowlist add HOST" % (len(order) - n, len(order), " and ".join(why)))
        kept = set(sent)
        cut = [(g, sum(1 for k in queues[g] if k in kept), sum(1 for k in queues[g] if k not in kept))
               for g in groups]
        cut = [c for c in cut if c[2]]
        for g, k, left in cut[:20]:
            print("note: from %s: %d kept, %d left out" % (
                N.label(names[g]) if g in names else "lines with no file", k, left))
        if len(cut) > 20:
            print("note: and %d more files with lines left out" % (len(cut) - 20))
    for key, s, f in differ:
        print("note: %s: the waiting line's settings are signed: %s; the file's settings were not used (%s)" % (
            I.esc(key), I.esc(json.dumps(s, sort_keys=True)), I.esc(json.dumps(f, sort_keys=True))))
    for w in out.get("warnings") or []:
        print("warning: %s" % shown(w))
    for x in out.get("dropped") or []:
        print("left out: %s: %s" % (I.esc(x.get("line", "")), I.esc(x.get("why", ""))))
    for x in out.get("notes") or []:
        print("note: %s" % I.esc(x))
    for k in out.get("pending_dropped") or []:
        print("left out of the waiting proposal (the page keeps 4096 lines): %s" % I.esc(k))
    if ticked and "decision_hash" not in out:
        # the daemon dropped every ticked line (round 6 review, L7): said plainly, no decision, no traceback
        gone = {x.get("line") for x in out.get("dropped") or []}
        for k in ticked:
            if k in gone or N.canon_key(k) in gone:
                print("the ticked line %s was dropped (above): no decision opened" % I.esc(k), file=sys.stderr)
        print("refused: no ticked line can be signed: no decision opened", file=sys.stderr)
        return 1
    if not ticked:
        print("nothing is ticked (an import's lines are suggestions): no decision opened. Read them on the local page "
              "under Needs you, and tick the ones the agent needs (one button ticks every line from a source), or "
              "--tick HOST here")
        return 0
    print("the decision adds the %d ticked line%s:" % (len(signs), "" if len(signs) == 1 else "s"))
    return _net_decision(state, out)


def _allowlist(a):
    """The allowlist commands (D24)."""
    from . import allowlist_import as I
    from . import net as N
    if a.acmd == "import":
        found = I.Found()
        rank = {}                                        # what kind of file each origin is (round 8 review, L3)

        def ranked(r):
            for e in found.hosts.values():
                for o in e["origins"]:
                    rank.setdefault(o, r)
        for d in a.hermes:
            I.read_hermes(os.path.expanduser(d), found)
        for d in a.claude_code:
            I.read_claude_code(os.path.expanduser(d), found)
        for f in a.mcp:
            I.read_mcp(os.path.expanduser(f), found)
        ranked(1)                                        # the agent's configs
        for d in a.scan:
            I.scan(os.path.expanduser(d), found)
        ranked(3)                                        # code read for URLs, last
        for f in a.hosts:
            I.read_hosts(os.path.expanduser(f), found)
        ranked(0)                                        # the owner's plain lists, first (each file is one reader's)
        signed = set()
        if a.state:
            v = _call(a.state, "GET", "net")
            signed = set(((v.get("net") or {}).get("hosts") or {}).keys()) if isinstance(v.get("net"), dict) else set()
        elif a.from_record or a.propose:
            print("refused: --from-record and --propose need --state (the daemon's state folder)", file=sys.stderr)
            return 2
        if a.from_record:
            I.from_record(found, _call(a.state, "GET", "net/record"))
            ranked(2)
        add, rows = I.proposal(found, signed)
        print(I.table(rows, found.notes))
        srcs = {k: s for k, s, w in rows if k in add}
        origins = I.origins(found, add)
        if a.json:
            fd = os.open(a.json + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump({"add": add, "sources": srcs, "origins": origins, "origin_ids": I.origin_ids(found, add),
                       "origin_rank": {o: r for o, r in rank.items() if any(o in v for v in origins.values())},
                           "rows": [{"host": k, "sources": s, "proposed": w} for k, s, w in rows],
                           "notes": found.notes}, f, indent=1, sort_keys=True)
            os.replace(a.json + ".tmp", a.json)
            print("wrote %s" % I.esc(a.json))
        if a.propose:
            if not add:
                print("nothing to add: no decision opened")
                return 0
            return _net_propose(a.state, add, srcs, origins, a.tick, I.origin_ids(found, add), rank)
        return 0
    if a.acmd == "propose":
        with open(a.file) as f:
            j = json.load(f)
        add = j.get("add") if isinstance(j, dict) else None
        if not isinstance(add, dict) or not add:
            print("refused: %s holds no lines to add (an import's --json file)" % a.file, file=sys.stderr)
            return 2
        return _net_propose(a.state, add, j.get("sources") if isinstance(j.get("sources"), dict) else {},
                            j.get("origins") if isinstance(j.get("origins"), dict) else {}, a.tick,
                            j.get("origin_ids") if isinstance(j.get("origin_ids"), dict) else None,
                            j.get("origin_rank") if isinstance(j.get("origin_rank"), dict) else None)
    if a.acmd == "reset-state":
        # only while the daemon can't read its allowlist state (round 7 review, L2)
        out = _call(a.state, "POST", "net/reset-state", {})
        print("reset: %sthe day's allowlist counts start again from nothing, and the record says so (and what was "
              "refused while the state couldn't be read)" % ("the unreadable file is kept as %s; " % shown(out["kept"])
                                                             if out.get("kept") else ""))
        return 0
    if a.acmd in ("add", "remove"):
        fields = {}
        if a.acmd == "add":
            for k in ("up_bytes_day", "down_bytes_day", "conns_day"):
                if getattr(a, k) is not None:
                    fields[k] = getattr(a, k)
            if a.ask:
                fields["ask"] = 1
        body = {"add": [a.host], "fields": {a.host: fields}} if a.acmd == "add" else {"remove": [a.host]}
        body["keep"] = True
        body["sources"] = {a.host: ["the command line: allowlist %s" % a.acmd]}
        body["typed"] = [a.host] if a.acmd == "add" else []       # the owner typed it: it starts ticked
        out = _call(a.state, "POST", "net/change", body)
        for w in out.get("warnings") or []:
            print("warning: %s" % shown(w))
        for x in out.get("notes") or []:
            print("note: %s" % shown(x))
        for k in out.get("pending_dropped") or []:
            print("left out of the waiting proposal (the page keeps 4096 lines): %s" % shown(k))
        return _net_decision(a.state, out)
    v = _call(a.state, "GET", "net")
    n = v.get("net")
    if a.acmd == "show":
        if n is None:
            print("no allowlist is signed: the agent reaches no outside host")
        elif v.get("problem"):
            print("the signed allowlist can't be read (%s): every connection is refused" % shown(v["problem"]))
        else:
            used = (v.get("today") or {}).get("used") or {}
            for key, e in sorted((n.get("hosts") or {}).items()):
                u = used.get(key) or {}
                print("%s  %s  today: %d connection%s, %d bytes up, %d down" % (
                    shown(key), json.dumps(e, sort_keys=True), u.get("conns", 0), "" if u.get("conns") == 1 else "s",
                    u.get("up", 0), u.get("down", 0)))
            lim = dict(v.get("defaults") or {}, **(n.get("limits") or {}))
            for k in sorted(lim):
                print("net.limits.%s %d%s" % (k, lim[k], "" if k in (n.get("limits") or {}) else
                                              " (a default the daemon holds: you haven't signed it)"))
        for w in v.get("warnings") or []:
            print("warning: %s" % shown(w))
        t = v.get("tried") or {}
        if t.get("hosts") or t.get("more"):
            # the same hosts the Limits page lists, the most recent first, with the owner's ticks (20 Dec decision)
            ticked = set((v.get("ticked") or {}).get("add") or [])
            print("hosts the agent tried that aren't on the allowlist (refused; tick them on the Limits page, where "
                  "one signature adds every ticked line):")
            for h in t.get("hosts") or []:
                print("  [%s] %s  refused %d time%s, last %s%s" % (
                    "-" if h.get("cant") or h.get("not_offered") else "x" if h["host"] in ticked else " ",
                    shown(h["host"]), h["count"], "" if h["count"] == 1 else "s", h.get("last"),
                    ": can't be signed: %s" % shown(h["cant"]) if h.get("cant") else
                    ": not offered: %s" % shown(h["not_offered"]) if h.get("not_offered") else ""))
                if h.get("warning"):
                    print("      warning: %s" % shown(h["warning"]))
            if t.get("left_this_minute"):
                print("  %d new host%s left off this minute (at most %d new hosts a minute enter the list)" % (
                    t["left_this_minute"], " was" if t["left_this_minute"] == 1 else "s were", t.get("new_per_min", 10)))
            if t.get("more"):
                print("  %d more host%s left off this list. The record names, in each run (or day with no run), the "
                      "first 50 refusals as rows and up to 50 more hosts in its counts; past those a refusal is only "
                      "counted, so some may not be listed anywhere (allowlist import --from-record lists the hosts the "
                      "record names)" % (t["more"], " was" if t["more"] == 1 else "s were"))
        return 0
    # check
    try:
        host, port, _ = N._split_hp(a.host)
        kind, host = N.normalise_host(host)
    except ValueError as e:
        print("refused: %s isn't a host (%s)" % (shown(a.host), e))
        return 1
    key = N.key_of(host, port)
    if n is None:
        print("refused: %s: no allowlist is signed" % shown(key))
        return 1
    if v.get("problem"):
        print("refused: the signed allowlist can't be read: every connection is refused")
        return 1
    hosts = n.get("hosts") or {}
    e = hosts.get(key)
    if e is None:
        others = [k for k in hosts if N._split_hp(k)[0] == host]
        print("refused: %s %s" % (shown(key), "is on the list on another port only (%s)" % ", ".join(others)
                                  if others else "isn't on the list"))
        why = N.proposable(host, port)
        print("it %s" % ("can't be signed: %s" % why if why else "can be added: trigpoint-daemon allowlist add %s"
                         % shown(key)))
        return 1
    print("allowed: %s%s" % (shown(key), ", after the owner allows it (ask every time)" if e.get("ask") else ""))
    print("  then: the TLS name must be %s, the name must resolve to public addresses only, and today's limits must "
          "have room" % shown(host))
    return 0


def main_safe(argv=None):
    """main, with the hook's promise kept: whatever goes wrong while it judges a call, it exits 2, which blocks the call
    in any Claude Code, onFailure or not (round 12 red team M3)."""
    args = sys.argv[1:] if argv is None else argv
    if args[:1] != ["tool-hook"]:
        try:
            return main(argv)
        except BrokenPipeError:                          # `status | head`: output cut short, no traceback (r16 L7)
            try:
                sys.stdout = open(os.devnull, "w")
            except OSError:
                pass
            return 0
    try:
        rc = main(argv)
    except SystemExit as e:
        rc = e.code if isinstance(e.code, int) else 2
    except BrokenPipeError:
        return 2
    except BaseException as e:                           # a fault reading the answer, a traceback: blocked
        print("refused: the hook couldn't read the daemon's answer (%s), so the call doesn't go out."
              % type(e).__name__, file=sys.stderr)
        return 2
    return rc if rc in (0, 2) else 2


if __name__ == "__main__":
    sys.exit(main_safe())
