# SPDX-License-Identifier: Apache-2.0
"""trigpoint-broker: run the tool broker, and its command-line twins. Every command but serve is the owner's, run as
the broker's own user (sudo -u trigpoint-tools ...); none takes a token or a pass as an argument.

  trigpoint-broker serve --config CONFIG
  trigpoint-broker login add NAME --config CONFIG       the login, from a hidden prompt (or one line on stdin)
  trigpoint-broker login remove NAME --config CONFIG
  trigpoint-broker login list --config CONFIG           names and when added, never the logins
  trigpoint-broker pass grant --agent A --harness H --out FILE [--days 30] --config CONFIG
  trigpoint-broker pass revoke ID|--all --config CONFIG
  trigpoint-broker pass list --config CONFIG
  trigpoint-broker pin SERVER [--yes] --config CONFIG   look at a server's program and tool list, and pin them
  trigpoint-broker status --config CONFIG
"""
import argparse
import fcntl
import hashlib
import json
import os
import re
import sys
import time

from . import config as CFG
from . import fsutil
from .fsutil import shown

TOKEN_SHAPES = (r"ghp_[A-Za-z0-9]{36}", r"gho_[A-Za-z0-9]{36}", r"ghu_[A-Za-z0-9]{36}", r"ghs_[A-Za-z0-9]{36}",
                r"ghr_[A-Za-z0-9]{36}", r"github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}",
                r"xox[bpae]-[A-Za-z0-9-]{10,}", r"xapp-[A-Za-z0-9-]{10,}",
                r"ghapp:[0-9]{1,12}:[0-9]{1,15}:[A-Za-z0-9+/]+={0,2}")   # a GitHub App (ghapp.py)


def _when(t):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else "-"


def read_secret(prompt, stdin=None, tty=None):
    """The login, never echoed: from a hidden prompt on the terminal, or one line on stdin when it isn't one (a
    secrets manager piping it in). Never from an argument."""
    stdin = stdin or sys.stdin
    if tty if tty is not None else stdin.isatty():
        import getpass
        return getpass.getpass(prompt)
    line = stdin.readline(8192)
    return line.rstrip("\r\n")


def main(argv=None, stdin=None):
    ap = argparse.ArgumentParser(prog="trigpoint-broker", description="The Trigpoint tool broker.")
    from . import __version__
    ap.add_argument("--version", action="version", version="trigpoint-broker " + __version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("serve", help="run the broker")
    p.add_argument("--config", required=True)
    p = sub.add_parser("login", help="the sealed logins")
    p.add_argument("what", choices=("add", "remove", "list"))
    p.add_argument("name", nargs="?")
    p.add_argument("--config", required=True)
    p = sub.add_parser("pass", help="the agents' passes")
    p.add_argument("what", choices=("grant", "revoke", "list"))
    p.add_argument("id", nargs="?")
    p.add_argument("--agent")
    p.add_argument("--harness")
    p.add_argument("--all", action="store_true", help="revoke: every pass (after restoring the state from a backup)")
    p.add_argument("--out", help="a new file the pass is written to, once (0600); install it for the agent")
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--config", required=True)
    p = sub.add_parser("pin", help="look at a server's program and tool list, and pin them")
    p.add_argument("server")
    p.add_argument("--yes", action="store_true", help="pin without asking (after reading what it shows)")
    p.add_argument("--config", required=True)
    p = sub.add_parser("status", help="the servers, their pins, logins and passes")
    p.add_argument("--config", required=True)
    a = ap.parse_args(argv)
    os.umask(0o077)
    try:
        c = CFG.load(a.config)
    except (OSError, CFG.ConfigError) as e:
        print("refused: the config can't be read: %s" % e, file=sys.stderr)
        return 2
    if a.cmd in ("serve", "pin"):
        # the commands that start servers as their users: CAP_SETUID and CAP_SETGID bounded to those users' ids
        # before anything else runs (J6 item 7)
        from .confine import ConfineError, confine
        try:
            confine(c)
        except ConfineError as e:
            print("refused: the broker holds CAP_SETUID or CAP_SETGID and can't bound them: %s, so it doesn't start" %
                  e, file=sys.stderr)
            return 2
    try:
        return {"serve": cmd_serve, "login": cmd_login, "pass": cmd_pass, "pin": cmd_pin,
                "status": cmd_status}[a.cmd](a, c, stdin)
    except fsutil.NotPrivate as e:
        print("refused: %s" % e, file=sys.stderr)
        return 2


def not_dumpable():
    """This process is no longer dumpable (PR_SET_DUMPABLE 0): the kernel writes no core for it whatever core_pattern
    says (apport, systemd-coredump), and no other process of its user may read its memory. Its memory holds every
    login (J8 item 11). False where it can't be set."""
    import ctypes
    try:
        return ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) == 0     # PR_SET_DUMPABLE
    except (OSError, AttributeError):
        return False


def cmd_serve(a, c, stdin):
    from .broker import Broker
    from .server import serve
    not_dumpable()
    try:
        b = Broker(c)
    except (OSError, ValueError) as e:
        print("refused: %s" % e, file=sys.stderr)
        return 2
    import signal

    def _term(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _term)
    try:
        serve(b, ready=lambda: print("Trigpoint broker on %s (the agent's MCP server: http://%s/mcp)" % (
            b.address, b.address), flush=True))
    except KeyboardInterrupt:
        pass
    except OSError as e:
        print("refused: %s isn't free (%s)" % (b.address, e.strerror), file=sys.stderr)
        return 2
    return 0


def cmd_login(a, c, stdin):
    from .store import Store, StoreError
    s = Store(c["store"])
    if a.what == "list":
        for n in s.names():
            info = s.info(n) or {}
            print("%s  added %s" % (n, _when(info.get("added"))))
        return 0
    if not a.name:
        print("refused: name the login (the name an upstream's config gives it)", file=sys.stderr)
        return 2
    if a.what == "remove":
        print("removed" if s.remove(a.name) else "there was no login %s" % a.name)
        return 0
    secret = read_secret("The %s login (not shown): " % a.name, stdin)
    if not secret:
        print("refused: nothing was given, and nothing was kept.", file=sys.stderr)
        return 2
    if not any(re.fullmatch(x, secret) for x in TOKEN_SHAPES):
        print("note: that isn't the shape of a GitHub or Slack token; kept as given.", file=sys.stderr)
    try:
        s.add(a.name, secret)
    except StoreError as e:
        print("refused: %s" % e, file=sys.stderr)
        return 2
    print("sealed and kept: %s. A running broker restarts the servers that use it." % a.name)
    return 0


def cmd_pass(a, c, stdin):
    from .passes import PassBook, write_pass_file
    book = PassBook(fsutil.private_dir(c["state"]))
    if a.what == "list":
        for e in book.list():
            print("%s  %s/%s  at %s  until %s  %s" % (e["id"], e["agent"], e["harness"], e["address"],
                                                    _when(e["expires"]), e["state"]))
        return 0
    if a.what == "revoke":
        if a.all:
            print("revoked %d pass(es): each is refused on its next call. Grant the agent a new one." %
                  book.revoke_all())
            return 0
        if not a.id:
            print("refused: name the pass's id (pass list shows them), or --all", file=sys.stderr)
            return 2
        print("revoked: it is refused on its next call" if book.revoke(a.id) else "there's no pass %s" % a.id)
        return 0
    if not (a.agent and a.harness and a.out):
        print("refused: grant takes --agent, --harness and --out (a new file the pass is written to)", file=sys.stderr)
        return 2
    if os.path.exists(a.out):
        print("refused: %s is there already; the pass goes into a new file" % a.out, file=sys.stderr)
        return 2
    # the pass is written first: a --out that can't be written refuses the grant before the agent's live pass is
    # revoked, and a grant refused after takes back the file it wrote (J25 generalist G-L2)
    secret = book.new_secret()
    try:
        write_pass_file(a.out, secret)
    except OSError as e:
        print("refused: %s can't be written (%s); nothing was granted or revoked" % (a.out, e.strerror or e),
              file=sys.stderr)
        return 2
    try:
        secret, pid = book.grant(a.agent, a.harness, c["address"], a.days, secret=secret)
    except (ValueError, OSError) as e:
        try:
            os.unlink(a.out)                             # the file this command made a moment ago
        except OSError:
            pass
        print("refused: %s" % (e if isinstance(e, ValueError) else "the pass book couldn't be written: %s" % e),
              file=sys.stderr)
        return 2
    print("pass %s for %s/%s at %s, until %s, written to %s (0600). Install it where the agent's user reads it: "
          "install -m 0440 -o root -g AGENTGROUP %s /etc/trigpoint/agent/broker.pass, then remove %s." % (
              pid, a.agent, a.harness, c["address"], _when(book.list()[-1]["expires"]), a.out, a.out, a.out))
    return 0


def cmd_pin(a, c, stdin):
    from .broker import pin_differences, pin_of
    from .maps import MapError, ToolMap
    from .backstop import Backstop as Redactor, Withheld
    from .broker import server_uid
    from .forwarder import Forwarder
    from .store import Store, StoreError
    from .upstream import StartError, Upstream, tools_sha256
    name = a.server
    conf = c["upstreams"].get(name)
    if conf is None:
        print("refused: no upstream %s in the config" % name, file=sys.stderr)
        return 2
    try:
        m = ToolMap.load(conf["map"])
    except (OSError, MapError) as e:
        print("refused: its map can't be read: %s" % e, file=sys.stderr)
        return 2
    token = None
    if conf.get("login"):
        try:
            token = Store(c["store"]).open(conf["login"])
        except StoreError as e:
            print("refused: %s" % e, file=sys.stderr)
            return 2
        if token is None:
            from .broker import BIN
            print("refused: no login %s is held: %s login add %s first" % (conf["login"], BIN, conf["login"]),
                  file=sys.stderr)
            return 2
    state = fsutil.private_dir(c["state"])
    red = Redactor()
    red.hold("login", token)
    # the server is started with a stand-in of its login's shape, never the login itself: pin runs a new build of a
    # server outside the broker's unit (no private /tmp, no walled set), so a build that misbehaves there gets nothing
    # worth having (J8 item 15). Its tool list doesn't depend on the login (a fine-grained GitHub token, a Slack bot
    # token: DEPLOY.md); if a server's did, the running broker, which starts it with the real login, finds the list
    # isn't the pinned one and refuses its calls
    from .upstream import stand_in
    from .ghapp import SHAPE, is_app
    standin = stand_in(SHAPE if is_app(token) else token) if token is not None else None
    red.hold("stand-in", standin)
    # a server with a forwarder is pointed at one here too, on a free port and never armed (it adds no login), so it
    # serves the same tool list as under the broker (GitHub's in its GITHUB_HOST layout)
    fwd = None
    if conf.get("forward"):
        try:                                             # its own port, unless the running broker holds it
            fwd = Forwarder(conf["forward"]["service"], conf["forward"]["port"], server_uid(conf),
                            mark=conf["forward"].get("mark")).start()
        except OSError:
            fwd = Forwarder(conf["forward"]["service"], 0, server_uid(conf), mark=conf["forward"].get("mark")).start()
    up = Upstream(name, conf, standin, red, os.path.join(state, "upstream-%s.log" % name), None,
                  None if conf.get("user") else fsutil.private_dir(os.path.join(state, "home-" + name)), fwd)
    red.hold("stand-in-given", up.stand_in)              # what the server is given: a stand-in of the stand-in
    try:
        up.start()
    except StartError as e:
        if fwd:
            fwd.stop()
        print("refused: %s" % red.scrub_str(str(e))[0], file=sys.stderr)    # what a server says never holds its login
        return 2
    try:
        # the list's hash is of what the server serves; what is shown, kept in the pin and served to the agent is
        # that list with any login in it removed
        try:
            tools, found = red.scrub(up.tools, _count=False)
        except Withheld:
            print("refused: %s's tool list held a login's pieces, or nests too deep to read whole: not pinned" % name,
                  file=sys.stderr)
            return 2
        if found:
            # a list that holds its login can't be pinned: the pin's hash is of the list as served, the list kept is
            # scrubbed, and the two never agree (J26 generalist G-L1: a pin that could never match)
            print("refused: %s's tool list holds its login (the server writes the login it is given into its own tool "
                  "list): not pinned; a server that does is not one to run" % name, file=sys.stderr)
            return 2
        from .upstream import J10_LAUNCH_KEYS, LAUNCH_KEYS, launch_sha256
        obs = {"binary": up.binary_sha256, "files": dict(up.files_sha256), "tools_sha256": tools_sha256(up.tools),
               "map_sha256": m.sha256, "launch_sha256": launch_sha256(conf), "launch_keys": list(LAUNCH_KEYS),
               "launch_sha256_j10": launch_sha256(conf, J10_LAUNCH_KEYS),
               "tools": tools}
    finally:
        up.stop("the pin was read")
        if fwd:
            fwd.stop()
    fit = m.fit(tools)
    unjudged = m.unjudged(tools)
    if (conf.get("login") and isinstance(token, str) and token.startswith("ghp_") and m.server == "github"):
        print("note: this login is a classic token (ghp_...), which v0 doesn't support: GitHub's server asks GitHub "
              "for a classic token's scopes at each start and hides the tools they don't allow, serving every tool "
              "when that ask fails. pin starts it with a stand-in, whose ask always fails, so the list pinned here is "
              "every tool, while the running broker's, with the real token, is the scopes' (and the pin doesn't "
              "match). Use a fine-grained token (github_pat_...), for which it asks nothing (DEPLOY.md; J6 item 6, J9 "
              "low FR-L2).", file=sys.stderr)
    pins_path = os.path.join(state, "pins.json")
    lock = os.open(os.path.join(state, "pins.lock"), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            pins = fsutil.read_json(pins_path, {}) or {}
            if not isinstance(pins, dict):
                raise ValueError("it isn't a JSON object")
        except (ValueError, RecursionError) as e:
            # a pins file that can't be read holds no pin: pinning starts it afresh, and every other server is pinned
            # again too (J20 generalist L2)
            print("the pins file %s can't be read (%s): it is started afresh with this pin; pin every other server "
                  "again too" % (pins_path, str(e)[:120]), file=sys.stderr)
            pins = {}
        old = pins.get(name)
        diff = pin_differences(old, obs)
        if old is not None and not isinstance(old, dict):
            old = None                                   # an entry that can't be read is pinned anew (J10 GEN-L3)
        print("%s: program %s (sha256 %s)" % (name, conf["command"], obs["binary"]))
        for p, h in sorted(obs["files"].items()):
            print("  runs %s (sha256 %s)" % (p, h))
        print("  map %s (sha256 %s)" % (conf["map"], obs["map_sha256"]))
        print("  started as: %s (sha256 %s of its whole entry in the broker's config: command, args, env, "
              "pin_files, user, home, login, token_env, account, map)" % (shown(" ".join([str(conf["command"])] + [str(x) for x in conf.get("args") or []]))[
                  :300], obs["launch_sha256"]))
        served = [t for t in tools if not m.hidden(t.get("name"))]
        pays = [t for t in served if m.klass(t.get("name")) == "pay"]
        print("  %d tools, list sha256 %s; %d listed to the agent%s, %d hidden by the map" % (
            len(tools), obs["tools_sha256"], len(served) - len(pays),
            " (and %d whose every call pays, not listed, refused if called: %s)" % (
                len(pays), ", ".join(sorted(shown(t.get("name")) for t in pays))) if pays else "",
            sum(1 for t in tools if m.hidden(t.get("name")))))
        _print_notes(m, conf, {t.get("name") for t in tools})
        if not diff and not fit and not unjudged:
            # the pin matches for the server as this command started it; the running broker may still be stuck on it
            # (a start whose tool list differed, a re-check that failed): said as it is, and the running broker is
            # told to start that server again, as a re-pin does (J6 item 6)
            run = _running_state(c, name)
            if run is not None and run[0] != "ok":
                pins[name] = dict(old, recheck_at=int(time.time()))
                fsutil.write_json(pins_path, pins)
                from .broker import BIN
                print("The pin matches for %s as this command started it, but the running broker has it %s (%s). It is "
                      "told to start %s again now; %s status says what it finds then." % (
                          name, run[0], shown(run[1] or "no reason given"), name, BIN))
                return 0
            print("The pin matches already: nothing to do.")
            return 0
        if diff:
            print("What differs from the pin: %s" % "; ".join(diff))
        olds = {t.get("name"): t for t in (old or {}).get("tools") or []}
        for t in sorted(tools, key=lambda t: str(t.get("name"))):
            n = t.get("name")
            if old is None or json.dumps(olds.get(n), sort_keys=True) != json.dumps(t, sort_keys=True):
                label = (" (hidden by the map)" if m.entry(n) and m.hidden(n) else " (not in the map: hidden)" if
                         m.hidden(n) else " (served)" if m.entry(n) else
                         " (served, not in the map: judged as a write naming no place)")
                print("\n  %s%s" % (shown(n), label))
                if m.hidden(n):
                    continue                             # the agent never sees it: named only
                # every change the agent would see: its description, title, annotations, each input field and its
                # description (J6 item 5); a tool new to the pin is shown whole
                for line in tool_changes(olds.get(n) if old is not None else None, t):
                    print("    " + line.replace("\n", "\n      "))
        if fit:
            print("\nrefused: the map doesn't fit this server's tools, so it isn't pinned:\n  %s" % "\n  ".join(fit),
                  file=sys.stderr)
            return 2
        if unjudged:
            print("\nrefused: these served tools have input fields the map neither judges nor lists as naming no "
                  "place (known), so it isn't pinned: %s. A field can name another place (another repo, account or "
                  "channel), and a call with it would be judged without it. Audit each against the server's code "
                  "(DEPLOY.md: after an upgrade), map it or add it to the tool's known, and pin again." %
                  ", ".join(unjudged), file=sys.stderr)
            return 2
        if not a.yes:
            sys.stderr.write("\nRead the descriptions above: the agent sees them. Pin %s as it is now? [y/N] " % name)
            sys.stderr.flush()
            ans = (stdin or sys.stdin).readline(100).strip().lower()
            if ans not in ("y", "yes"):
                print("not pinned")
                return 1
        pins[name] = dict(pin_of(obs), tools=tools, pinned_at=int(time.time()))
        fsutil.write_json(pins_path, pins)
    finally:
        os.close(lock)
    print("pinned %s. A running broker takes the new pin within a few seconds." % name)
    return 0


def _leaves(v):
    """{path: value} for each leaf of a JSON value (a.b, a[0]); an empty object or list is a leaf."""
    out, stack = {}, [("", v)]
    while stack:
        p, x = stack.pop()
        if isinstance(x, dict) and x:
            stack.extend(("%s.%s" % (p, k) if p else str(k), y) for k, y in x.items())
        elif isinstance(x, list) and x:
            stack.extend(("%s[%d]" % (p, i), y) for i, y in enumerate(x))
        else:
            out[p] = x
    return out


def tool_changes(old, new):
    """Every difference between a tool as pinned and as served now, one line each, for the owner: + a part it gained,
    - one it lost, ~ one that changed (with what it was). old None: a tool new to the pin, shown whole."""
    def j(v):
        return shown(json.dumps(v, ensure_ascii=False, sort_keys=True))
    # icons are pictures (base64 that runs to kilobytes): said as changed, never printed (J8 low GEN-L4)
    def pics(t):
        return {k: ("(%d icons)" % len(v) if isinstance(v, list) else "(an icon)") if k == "icons" else v
                for k, v in (t or {}).items() if k != "name"}
    a = _leaves(pics(old)) if pics(old) else {}
    b = _leaves(pics(new)) if pics(new) else {}
    out = []
    for p in sorted(set(a) | set(b)):
        if p not in a:
            out.append("+ %s: %s" % (shown(p), j(b[p])))
        elif p not in b:
            out.append("- %s: %s" % (shown(p), j(a[p])))
        elif j(a[p]) != j(b[p]):
            out.append("~ %s: %s (was %s)" % (shown(p), j(b[p]), j(a[p])))
    return out


def _running_state(c, name):
    """(state, why) of one server in the running broker, from its status.json; None when no broker runs."""
    st = fsutil.read_json(os.path.join(c["state"], "status.json"), None)
    if not isinstance(st, dict):
        return None
    try:
        os.kill(st.get("pid", 0), 0)
    except (OSError, TypeError):
        return None
    u = (st.get("upstreams") or {}).get(name)
    return (u.get("state"), u.get("why")) if isinstance(u, dict) else None


def _print_notes(m, conf, served=None):
    """What the tool map says the broker can't see from a call (a tool that acts where its call doesn't say, the
    login's own account), for the owner: shown when they pin and in status (J2 item 1)."""
    notes = [(n, line) for n, line in m.notes() if served is None or n in served]
    if not notes:
        return
    print("  what its map says of tools whose call doesn't show everything%s:" % (
        "" if conf.get("account") is None else " (the login's own account, as the config names it: %s)" %
        conf["account"]))
    for n, line in notes:
        print("    %s: %s" % (shown(n), shown(line)))
    if os.path.basename(str(conf.get("map") or "")) == "github.json":
        # a dependency the map rests on, named for the owner who pins (J18 generalist L6)
        print("  a dependency: a call's sha, tag, ref, branch or from_branch goes into a GitHub REST path unjudged, and "
              "is kept inside its repo only by go-github's refusal of a \"..\" in any URL path (v92, in the pinned "
              "build): a server built on a go-github without that refusal needs its map audited again")


def cmd_status(a, c, stdin):
    from .passes import NOTICE_DAYS, PassBook
    from .store import Store
    from .wall import status_line
    # the wall first: as root it is asked of nft. The broker's own files are read only by their owner (fsutil
    # refuses another's), so when root isn't the state's owner the rest is the broker's user's to see (J9 item 10)
    print(status_line())
    try:
        owner = os.stat(c["state"]).st_uid
    except OSError:
        owner = None
    if os.geteuid() == 0 and owner != 0:
        from .broker import BIN
        print("the rest of status is read from the broker's own files, which only its user reads: sudo -u "
              "trigpoint-tools %s status --config %s" % (BIN, shown(c.get("_path") or "CONFIG")))
        return 0
    state = c["state"]
    st = fsutil.read_json(os.path.join(state, "status.json"), None)
    pins = fsutil.read_json(os.path.join(state, "pins.json"), {}) or {}
    running = False
    if st:
        try:
            os.kill(st.get("pid", 0), 0)
            running = True
        except (OSError, TypeError):
            running = False
    print("broker at %s: %s" % (c["address"], ("running since %s" % _when(st.get("started"))) if running
                                else "not running"))
    for name in sorted(c["upstreams"]):
        u = (st or {}).get("upstreams", {}).get(name, {}) if running else {}
        pin = pins.get(name)
        if pin is not None and not isinstance(pin, dict):
            pin = None                                   # an entry that can't be read: not pinned (J10 GEN-L3)
        print("  %s: %s%s; %s" % (name, u.get("state", "-") if running else "not running",
                                  " (%s)" % shown(u["why"]) if u.get("why") else "",
                                  "pinned %s, %d tools" % (_when(pin.get("pinned_at")), len(pin.get("tools") or []))
                                  if pin else "not pinned"))
        uc = c["upstreams"][name]
        if pin and isinstance(uc.get("map"), str):
            from .broker import BIN
            # the map on disk now, against the pinned one (J23 box BX-L2): a map changed under a running broker is
            # said here, as the daemon's status says it, never "ok" alone
            try:
                with open(uc["map"], "rb") as f:
                    now = hashlib.sha256(f.read(8 << 20)).hexdigest()
            except OSError:
                now = None
            if u.get("withheld") and (now is None or (pin.get("map_sha256") and now != pin.get("map_sha256"))):
                # the broker started on it already (J24 box BX-L2): the pin doesn't match now, and every call is refused
                print("    its map on disk (%s) %s: the broker started on it, so its pin doesn't match and its calls are "
                      "refused now, until you pin it again (%s pin %s)" % (
                          shown(uc["map"]), "can't be read" if now is None else "is no longer the pinned one", BIN,
                          name))
            elif now is None:
                print("    its map (%s) can't be read now: the broker refuses its calls once it reads it again, and "
                      "the daemon counts every tool as reaching paths" % shown(uc["map"]))
            elif pin.get("map_sha256") and now != pin.get("map_sha256"):
                print("    its map on disk (%s) is no longer the pinned one: its calls are refused from the broker's "
                      "next start or re-check of it until you pin it again (%s pin %s), and the daemon counts every "
                      "tool as reaching paths meanwhile" % (shown(uc["map"]), BIN, name))
        if u.get("withheld"):
            print("    started with a stand-in in place of its login: its program, files, map or its entry in the "
                  "broker's config aren't the pinned ones (or it was never pinned); its calls are refused until you "
                  "pin it (J9 item 5, J11 item 5)")
        print("    runs as %s" % ("its own user %s" % uc["user"] if uc.get("user") else
                                  "the broker's own user: it can read every login the broker holds and the broker's "
                                  "state; give it a user of its own (user, DEPLOY.md)"))
        try:
            from .maps import ToolMap
            _print_notes(ToolMap.load(c["upstreams"][name]["map"]), c["upstreams"][name],
                         {t.get("name") for t in pin.get("tools") or []} if pin else None)
        except Exception as e:                           # status still says the rest
            print("    its tool map can't be read (%s)" % shown(str(e)[:200]))
    s = Store(c["store"])
    names = s.names()
    print("logins: %s" % (", ".join(names) if names else "none"))
    for e in PassBook(state).list():
        if e["state"] in ("good", "expires soon"):
            print("pass %s %s/%s until %s%s" % (e["id"], e["agent"], e["harness"], _when(e["expires"]),
                                                "  (expires within %d days: grant a new one)" % NOTICE_DAYS
                                                if e["state"] == "expires soon" else ""))
    if running and st.get("redacted"):
        print("held logins removed from answers to the agent since start: %d (see events.jsonl)" % st["redacted"])
    return 0


def main_safe(argv=None):
    try:
        return main(argv)
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main_safe())
