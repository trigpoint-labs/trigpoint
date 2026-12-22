# SPDX-License-Identifier: Apache-2.0
"""The wall's checks, run by root from the units (joint review J8 item 1): the broker's, the daemon's and the agent's
units start only when the wall is loaded, the broker's and the agent's only once their own cgroup is in its walled set,
and a timer looks again between starts. Standard library only; it runs `nft`, `unshare` (to load the wall's file in a network namespace of its own, to
compare) and `systemctl`, and nothing else.

    trigpoint-wall-check systemd          systemd is 255 or later (NFTSet= is read at all; J8 item 13); and says,
                                          and keeps for status, what of the units' other lines is in force here:
                                          SocketBindDeny/Allow (systemd built +BPF_FRAMEWORK) and the AppArmor
                                          profile trigpoint-walled (J14 items 3, 4)
    trigpoint-wall-check table [FILE]     the live table inet trigpoint is the wall's file's (/etc/trigpoint/wall.nft):
                                          every chain, hook, set and rule, in order
    trigpoint-wall-check egress [FILE]    as table, and the table's out chain has the allowlist's rows exactly
                                          (DAEMON_SPEC D24): the loopback's answers by connection state, the agent's
                                          marked row to 788, and the egress proxy's user's rows, in order (round 3
                                          review, L3: an old or edited wall file with no such rows fails)
    trigpoint-wall-check loaded           the wall's unit, after its nft -f: keeps the table as loaded (compared
                                          with where the file can't be loaded apart), then as table
    trigpoint-wall-check member UNIT      the unit's cgroup is in the walled set (looked for up to 5 seconds)
    trigpoint-wall-check watch [UNIT...]  the table, and each unit named that is running in the set; else the wall's
                                          unit is restarted (which loads the table again and restarts every unit that
                                          Requires= it, so their cgroups are put back in the set)

Each check exits 0 when it holds and 1, with one line on stderr (the journal), when it doesn't: as an ExecStartPre=+
or ExecStartPost=+ of a unit, a check that fails stops the unit starting. What each found is kept for status in
/run/trigpoint-wall/state.json (0644: names of units and what was found, nothing secret), which
`trigpoint-broker status` reads."""
import json
import re
import os
import subprocess
import sys
import time

NFT = "/usr/sbin/nft"
SYSTEMCTL = "/usr/bin/systemctl"
TABLE = ("inet", "trigpoint")
SET = "walled"
CHAINS = ("in", "out")
STATE_DIR = "/run/trigpoint-wall"
WALLED_UNITS = ("trigpoint-broker.service", "agent.service")
WALL_UNIT = "trigpoint-wall.service"
MIN_SYSTEMD = 255


def run(argv, timeout=20):
    """(exit code, stdout): never raises for a program that fails or isn't there."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env={"PATH": "/usr/sbin:/usr/bin"})
        return p.returncode, p.stdout
    except (OSError, subprocess.TimeoutExpired):
        return 127, ""


WALL_FILE = "/etc/trigpoint/wall.nft"
UNSHARE = "/usr/bin/unshare"


def _norm(items):
    """The table's parts as nft -j lists them, without what changes from one load to the next (handles, the set's
    elements, a named counter's numbers, nft's own metainfo): [(kind, {...})], in order."""
    out = []
    for i in items:
        if not isinstance(i, dict):
            continue
        for kind, v in i.items():
            if kind == "metainfo" or not isinstance(v, dict):
                continue
            v = {k: x for k, x in v.items() if k not in ("handle", "elem")}
            if kind == "counter":                        # a named counter's numbers grow: its name is the table's
                v = {k: x for k, x in v.items() if k not in ("packets", "bytes")}
            out.append((kind, json.dumps(v, sort_keys=True)))
    return out


def _listing(argv):
    rc, out = run(argv)
    if rc != 0:
        return None
    try:
        return json.loads(out).get("nftables") or []
    except (ValueError, AttributeError):
        return None


def table(wall_file=None):
    """(True, None) when the live table is the wall's file's table: every chain, hook, set and rule as the file has
    them, in order (J9 item 11: a table whose rows were flushed, or that lost or gained a row, isn't the wall). The
    file's table is made in a network namespace of its own (unshare -n), never this machine's, and compared. Else
    (False, why)."""
    live = _listing([NFT, "-j", "list", "table", TABLE[0], TABLE[1]])
    if live is None:
        return False, "the table %s %s isn't loaded" % TABLE
    names = {(k, json.loads(v).get("name")) for k, v in _norm(live)}
    if ("set", SET) not in names:
        return False, "the table %s %s has no set %s" % (TABLE + (SET,))
    missing = [c for c in CHAINS if ("chain", c) not in names]
    if missing:
        return False, "the table %s %s has no chain %s" % (TABLE + (", ".join(missing),))
    f = wall_file or WALL_FILE
    # nft's own words when the file doesn't load (exit 3), so a broken wall file says why (J11 low BX-L4)
    rc, out = run([UNSHARE, "-n", "/bin/sh", "-c", '%s -f "$1" 2>&1 >/dev/null || exit 3; %s -j list table %s %s' % (
        NFT, NFT, TABLE[0], TABLE[1]), "sh", f])
    if rc == 3:
        said = " ".join((out or "").split())[:240]
        return None, "the wall's file %s doesn't load (nft says: %s)" % (f, said or "nothing")
    want = None
    if rc == 0:
        try:
            want = json.loads(out).get("nftables") or []
        except (ValueError, AttributeError):
            want = None
    if want is None:
        # the namespace compare can't run here (no unshare, no namespaces): compared instead with the table as the
        # wall's own unit loaded it, kept right after its nft -f (loaded, below), so a row flushed, lost or added is
        # still found and mended (J11 low GEN-L5). With no such copy: None, not False: refused for a start (fail
        # closed), and the timer's watch doesn't restart the wall for it, which can't mend it (J10 low FR-L4)
        kept = _kept()
        if kept is not None:
            if _norm(live) != kept:
                return False, "the live table %s %s isn't the one the wall's unit loaded (a row flushed, lost or " \
                    "added)" % TABLE
            return True, None
        return None, ("the wall's file %s can't be loaded in a network namespace of its own (unshare -n, nft -f) to "
                      "compare with the live table, so the table can't be checked on this machine" % f)
    if _norm(live) != _norm(want):
        return False, "the live table %s %s isn't the one %s holds (a row flushed, lost or added)" % (TABLE + (f,))
    return True, None


AGENT_USER = "agent"
EGRESS_USER = "trigpoint-egress"
EGRESS_V4 = ("0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 168.63.129.16, 169.254.0.0/16, 172.16.0.0/12, "
             "192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, "
             "203.0.113.0/24, 224.0.0.0/3")
# fe80:: to the end: link-local, site-local (fec0::/10) and multicast as one range, as nft lists them (round 7, N2)
EGRESS_V6 = ("::/96, ::ffff:0.0.0.0/96, ::ffff:0:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48, 100::/63, 2001::/23, "
             "2001:db8::/32, 2002::/16, 3fff::/20, 5f00::/16, fc00::/7, fe80::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")


def egress_rows(text, agent=(AGENT_USER, None), egress=(EGRESS_USER, None)):
    """None when the out chain's listing (nft list chain inet trigpoint out) has the allowlist's rows as the broker's
    wall.nft writes them: the loopback's answers by connection state, before any user's row; the agent's marked row
    to 788; and the egress proxy's user's rows, exactly and in order, with no other row naming that user. Else why.
    agent and egress are (name, uid): nft prints either."""
    def who(u):
        name, uid = u
        return r"meta skuid (?:%s%s)" % (re.escape(name), "" if uid is None else "|%d" % uid)
    rules = [re.sub(r"\s+", " ", ln).strip() for ln in text.splitlines()]
    rules = [re.sub(r"counter packets \d+ bytes \d+", "counter", r) for r in rules if r and not r.startswith(
        ("table ", "chain ", "type ", "}", "#"))]
    first_user = next((i for i, r in enumerate(rules) if r.startswith("meta skuid") or "socket cgroupv2" in r),
                      len(rules))
    if 'oif "lo" ct direction reply accept' not in rules[:first_user]:
        return "the out chain doesn't let the loopback's answers out by connection state before the users' rows"
    a = who(agent)
    if not any(re.fullmatch(r"%s ip daddr 127\.0\.0\.1 tcp dport 788 meta mark set 0x0*788 accept" % a, r)
               for r in rules):
        return "the out chain has no marked row for the agent's user to the allowlist's egress proxy (788)"
    e = who(egress)
    want = [r"%s oif \"lo\" ip daddr 127\.0\.0\.53 meta l4proto \{ tcp, udp \} th dport 53 accept" % e,
            r"%s oif \"lo\" ip daddr 127\.0\.0\.1 tcp dport 782 accept" % e,
            r"%s oif \"lo\" reject" % e,
            r"%s ip daddr \{ %s \} reject( with icmp port-unreachable)?" % (e, re.escape(EGRESS_V4)),
            r"%s ip6 daddr \{ %s \} reject( with icmpv6 port-unreachable)?" % (e, re.escape(EGRESS_V6)),
            r"%s meta l4proto tcp accept" % e,
            r"%s reject" % e]
    mine = [r for r in rules if re.match(e + " ", r)]
    if len(mine) != len(want) or not all(re.fullmatch(w, r) for w, r in zip(want, mine)):
        return ("the out chain's rows for the egress proxy's user aren't the wall's (%d row(s), want %d: the resolver, "
                "the daemon's agent port, the loopback refused, the private ranges refused, TCP, the rest refused)"
                % (len(mine), len(want)))
    i = rules.index(mine[0])
    if rules[i:i + len(mine)] != mine:
        return "the out chain's rows for the egress proxy's user aren't together, in order"
    return None


def egress(wall_file=None):
    """table(), then egress_rows() on the live out chain."""
    ok, why = table(wall_file)
    if not ok:
        return ok, why
    import pwd
    try:
        au, eu = pwd.getpwnam(AGENT_USER).pw_uid, pwd.getpwnam(EGRESS_USER).pw_uid
    except KeyError:
        return False, "no user %s or %s on this machine" % (AGENT_USER, EGRESS_USER)
    rc, out = run([NFT, "list", "chain", TABLE[0], TABLE[1], "out"])
    if rc != 0:
        return False, "the table %s %s has no out chain to read" % TABLE
    why = egress_rows(out, (AGENT_USER, au), (EGRESS_USER, eu))
    return (False, why) if why else (True, None)


KEPT = "loaded.json"


def _kept():
    try:
        with open(os.path.join(STATE_DIR, KEPT)) as f:
            k = json.load(f)
        return [tuple(x) for x in k] if isinstance(k, list) else None
    except (OSError, ValueError, TypeError):
        return None


def keep_loaded():
    """Right after the wall's unit loaded the file (its ExecStartPost): the live table as loaded, for table() to
    compare with where the namespace compare can't run. Root's, in /run (gone at reboot, made again at the load)."""
    live = _listing([NFT, "-j", "list", "table", TABLE[0], TABLE[1]])
    if live is None:
        return False
    try:
        os.makedirs(STATE_DIR, mode=0o755, exist_ok=True)
        if os.stat(STATE_DIR).st_uid == os.geteuid():
            os.chmod(STATE_DIR, 0o755)
        path = os.path.join(STATE_DIR, KEPT)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
        # 0644 whatever the umask of the unit that ran the check (the daemon's is 0077: its ExecStartPre made the file
        # root's alone, and the broker's user's status said no check had run: J12 rig low)
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w") as f:
            json.dump([list(x) for x in _norm(live)], f)
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def members():
    """The cgroups in the walled set, as nft names each element (system.slice/NAME.service, or its cgroup id when nft
    can't name its path), or None when it can't be listed. Only the elements themselves: an element's comment or
    other attributes are never taken for one (J9 item 11, low BX-L14)."""
    items = _listing([NFT, "-j", "list", "set", TABLE[0], TABLE[1], SET])
    if items is None:
        return None
    found = set()
    for i in items:
        st = i.get("set") if isinstance(i, dict) else None
        if not isinstance(st, dict):
            continue
        for x in st.get("elem") or []:
            if isinstance(x, dict):                      # {"elem": {"val": ..., "comment": ...}}
                x = (x.get("elem") or {}).get("val") if isinstance(x.get("elem"), dict) else x.get("val")
            if isinstance(x, bool):
                continue
            if isinstance(x, int):
                found.add(str(x))
            elif isinstance(x, str):
                found.add(x.strip("/"))
    return found


CGROUP_ROOT = "/sys/fs/cgroup"


def in_set(cg, got):
    """True if the cgroup (its path) is among the set's elements: nft lists one by its path, or by its cgroup id (the
    inode number of its folder under the cgroup v2 mount) when it can't name the path."""
    if not cg or got is None:
        return False
    if cg in got:
        return True
    try:
        return str(os.stat(os.path.join(CGROUP_ROOT, cg)).st_ino) in got
    except OSError:
        return False


def cgroup_of(unit):
    """The unit's cgroup as the set names it (system.slice/trigpoint-broker.service), or None when it has none."""
    rc, out = run([SYSTEMCTL, "show", "-p", "ControlGroup", "--value", unit])
    cg = out.strip().strip("/") if rc == 0 else ""
    return cg or None


def active(unit):
    """True only for a unit that is running: active (or reloading). One that is activating (starting, or waiting to
    restart after a failure, its cgroup pruned) isn't: its own start checks its place in the set (J9 item 3)."""
    rc, out = run([SYSTEMCTL, "is-active", unit])
    return out.strip() in ("active", "reloading")


def systemd_version():
    return _systemd()[0]


def _systemd():
    """(version, the build's feature words: +BPF_FRAMEWORK, -APPARMOR, ...)."""
    rc, out = run([SYSTEMCTL, "--version"])
    try:
        v = int(out.split()[1])
    except (IndexError, ValueError):
        v = None
    return v, {w for w in out.split() if w[:1] in "+-" and w[1:].replace("_", "").isalnum()}


APPARMOR_ENABLED = "/sys/module/apparmor/parameters/enabled"
APPARMOR_PROFILES = "/sys/kernel/security/apparmor/profiles"
PROFILE = "trigpoint-walled"


def apparmor_state():
    """"enforce" when AppArmor is on and the profile the walled units name (AppArmorProfile=trigpoint-walled) is loaded
    to enforce; "complain" when loaded only to complain (it denies nothing then); "not loaded" when AppArmor is on
    and the profile isn't loaded (the units then don't start: their AppArmorProfile= has no - prefix); "off" when
    AppArmor isn't on (the units' line does nothing then); "unknown" when it can't be told (not root)."""
    try:
        with open(APPARMOR_ENABLED) as f:
            on = f.read().strip() == "Y"
    except OSError:
        return "off"
    if not on:
        return "off"
    try:
        with open(APPARMOR_PROFILES) as f:
            lines = f.read().splitlines()
    except OSError:
        return "unknown"
    for line in lines:
        name, _, mode = line.rpartition(" (")
        if name == PROFILE:
            return mode.rstrip(")") or "unknown"
    return "not loaded"


def in_force_lines(socket_bind, apparmor, sd_apparmor=True):
    """What the walled units' SocketBind and AppArmor lines do on this machine, in words; [] where both are in force:
    the profile in force only when it is loaded to enforce and systemd reads AppArmorProfile= (+APPARMOR); anything
    else, a state that can't be told included, is said (J15 fix reviewer L4)."""
    out = []
    if not socket_bind:
        out.append("systemd here is built without the BPF framework (-BPF_FRAMEWORK): the broker's and the agent's "
                   "units' SocketBindDeny= and SocketBindAllow= lines are read and do nothing, so a server taken over "
                   "and the agent can each listen on a loopback port of their choosing and find the other's in "
                   "/proc/self/net (the wall still refuses every packet between them: DEPLOY.md, What the units can't "
                   "hide from each other)")
    if apparmor not in ("off", None) and sd_apparmor is False:
        out.append("systemd here is built without AppArmor (-APPARMOR): it ignores the units' AppArmorProfile=%s, so "
                   "neither runs under it and the socket tables stay readable (DEPLOY.md, What the units can't hide "
                   "from each other)" % PROFILE)
    elif apparmor == "off":
        out.append("AppArmor is off: the units' AppArmorProfile=%s does nothing, so a server taken over and the agent "
                   "can each read in /proc/self/net the ports, addresses and socket names the other picks, a channel "
                   "of a few bytes at a time with no packet and no file (DEPLOY.md, What the units can't hide from "
                   "each other)" % PROFILE)
    elif apparmor == "complain":
        out.append("the AppArmor profile %s is loaded to complain only: it denies nothing, so /proc/self/net is read "
                   "as if it weren't there (load it to enforce: apparmor_parser -r /etc/apparmor.d/%s)" % (PROFILE,
                                                                                                         PROFILE))
    elif apparmor == "not loaded":
        out.append("AppArmor is on and the profile %s isn't loaded: the broker's and the agent's units won't start "
                   "until it is (apparmor_parser -r /etc/apparmor.d/%s)" % (PROFILE, PROFILE))
    elif apparmor == "unknown" or apparmor is None:
        out.append("AppArmor is on, and whether the profile %s is loaded to enforce can't be told here (the kernel's "
                   "list of profiles isn't readable: root's trigpoint-wall-check can tell)" % PROFILE)
    elif apparmor != "enforce":
        out.append("the AppArmor profile %s is loaded in %s mode, not to enforce: it may deny nothing (load it to "
                   "enforce: apparmor_parser -r /etc/apparmor.d/%s)" % (PROFILE, str(apparmor)[:20], PROFILE))
    return out


def in_force_now():
    """(socket_bind, apparmor, sd_apparmor) as this machine has them now."""
    v, feats = _systemd()
    return "+BPF_FRAMEWORK" in feats, apparmor_state(), "-APPARMOR" not in feats


YAMA_SCOPE = "/proc/sys/kernel/yama/ptrace_scope"


def ptrace_scope():
    """kernel.yama.ptrace_scope (0 classic, 1 a process's own descendants only, 2 admin only, 3 none), or None when
    Yama isn't there or it can't be read."""
    try:
        with open(YAMA_SCOPE) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def ptrace_lines(scope, apparmor, sd_apparmor=True):
    """What holds against tracing between the agent's processes (box J19 BX-L2), in words; [] where it holds: Yama's
    scope at 1 or more (a process may then trace only its own descendants, and agent-watch and the harness are
    no descendants of any process of the agent's), or the walled profile in force (its deny ptrace (trace)). The
    unit's end (agent-watch's exit, what the runner's verdict rests on for an API error the harness ended on) rests
    on one of them."""
    if isinstance(scope, int) and scope >= 1:
        return []
    if apparmor == "enforce" and sd_apparmor is not False:
        return []
    return ["neither Yama's ptrace scope (kernel.yama.ptrace_scope is %s) nor the AppArmor profile %s's deny ptrace "
            "is in force: a process the agent leaves running can trace agent-watch or the harness, so the agent's "
            "unit's end, which the runner's verdict rests on for a run that ended on an API error, can be forged "
            "(the daemon's DEPLOY.md, What this doesn't catch; set kernel.yama.ptrace_scope=1)"
            % ("unreadable" if scope is None else scope, PROFILE)]


DOOR_CONFIG = "/etc/trigpoint-door/config.json"
AGENT_UNIT = "agent.service"
DOOR_DEFAULT_INFLIGHT = 4        # the door at 7914177 (door/core.py): an agent's entry with no max_inflight
CC_DEFAULT_SUBAGENTS = 20        # Claude Code 2.1.337: CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS unset
INFLIGHT_MARGIN = 3              # over the main agent's call and one each for the subagents (8 for 4, as shipped)


def inflight_now():
    """(max_inflight, subagents) for the agent agent.service runs: the door's entry for the agent its
    ANTHROPIC_BASE_URL names (/a/AGENT/...), the door's default where the entry sets none, and the subagents Claude
    Code runs at once (CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS, Claude Code's default where unset). None where there is
    no agent's unit or no door config here; a string, why, where they can't be read (J20 item 2)."""
    rc, out = run([SYSTEMCTL, "show", AGENT_UNIT, "-p", "Environment", "--value"])
    if rc != 0 or not out.strip():
        return None
    env = dict(x.split("=", 1) for x in out.split() if "=" in x)
    m = re.search(r"/a/([^/]+)/", env.get("ANTHROPIC_BASE_URL", ""))
    if not m:
        return None
    try:
        sub = int(env.get("CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS") or CC_DEFAULT_SUBAGENTS)
    except ValueError:
        sub = CC_DEFAULT_SUBAGENTS
    try:
        with open(DOOR_CONFIG) as f:
            c = json.load(f)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        return "the door's config %s can't be read (%s)" % (DOOR_CONFIG, type(e).__name__)
    a = (c.get("agents") or {}).get(m.group(1)) if isinstance(c, dict) else None
    if not isinstance(a, dict):
        return "the door's config names no agent %s, the one agent.service's ANTHROPIC_BASE_URL names" % m.group(1)
    raw = a.get("max_inflight", DOOR_DEFAULT_INFLIGHT)
    try:
        mi = int(raw)                                    # as the door reads it (int(...)): 8, 8.0 and "8" are 8
    except (TypeError, ValueError):
        return "the door's max_inflight for %s (%s) isn't a number the door can read" % (m.group(1), str(raw)[:40])
    return mi, sub


def inflight_lines(found):
    """What the door's max_inflight means for a run with subagents, in words; [] where it leaves the margin (J20 item
    2: an upgraded box kept the door's default 4, and honest runs with four subagents read 3)."""
    if found is None:
        return []
    if isinstance(found, str):
        return ["what the door takes of the agent's calls at once can't be told: %s" % found]
    mi, sub = found
    want = sub + 1 + INFLIGHT_MARGIN
    if mi >= want:
        return []
    return ["the door takes fewer of the agent's calls at once than its harness can make (max_inflight %d; Claude "
            "Code runs %d subagents at once, so its calls in flight reach %d, and the door wants %d for a margin): an "
            "honest run with subagents can be refused at the door and read 3. Set max_inflight to %d for the agent "
            "in %s and restart the door (the daemon's DEPLOY.md), or lower CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS in "
            "agent.service" % (mi, sub, sub + 1, want, want, DOOR_CONFIG)]


def note(**found):
    """What was found, for status: merged into /run/trigpoint-wall/state.json."""
    try:
        os.makedirs(STATE_DIR, mode=0o755, exist_ok=True)
        if os.stat(STATE_DIR).st_uid == os.geteuid():
            os.chmod(STATE_DIR, 0o755)
        path = os.path.join(STATE_DIR, "state.json")
        try:
            with open(path) as f:
                st = json.load(f)
        except (OSError, ValueError):
            st = {}
        if not isinstance(st, dict):
            st = {}
        units = dict(st.get("units") or {}, **found.pop("units", {}))
        st.update(found, units=units, at=int(time.time()))
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
        # 0644 whatever the umask of the unit that ran the check (the daemon's is 0077: its ExecStartPre made the file
        # root's alone, and the broker's user's status said no check had run: J12 rig low)
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w") as f:
            json.dump(st, f, sort_keys=True)
        os.replace(tmp, path)
    except OSError:
        pass


def _last():
    try:
        with open(os.path.join(STATE_DIR, "state.json")) as f:
            st = json.load(f)
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def say(line):
    """To stderr (the unit's journal) and to the system log (its journal too), so a refusal is in the journal even
    where the unit's own output goes to a file (the agent's: J9 low BX-L10)."""
    print("trigpoint-wall-check: " + line, file=sys.stderr, flush=True)
    try:
        import syslog
        syslog.openlog("trigpoint-wall-check")
        syslog.syslog(syslog.LOG_WARNING, line)
    except Exception:
        pass


def check_member(unit, wait=5.0):
    """(True, None) when the unit's cgroup is in the walled set (looked for up to `wait` seconds: systemd puts it
    there as the unit starts), else (False, why)."""
    end = time.monotonic() + wait
    while True:
        cg = cgroup_of(unit)
        got = members()
        if in_set(cg, got):
            return True, None
        if time.monotonic() >= end:
            if got is None:
                return False, "the walled set can't be listed (is the table loaded?)"
            if not cg:
                return False, "%s has no cgroup (is it running?)" % unit
            return False, "%s's cgroup %s isn't in the walled set: its unit needs NFTSet=cgroup:inet:trigpoint:walled " \
                "(systemd %d or later)" % (unit, cg, MIN_SYSTEMD)
        time.sleep(0.25)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    what = argv[0] if argv else ""
    if what == "--version":
        from . import __version__
        print("trigpoint-wall-check " + __version__)
        return 0
    if what == "systemd":
        v, feats = _systemd()
        if v is None or v < MIN_SYSTEMD:
            say("systemd is %s: the wall needs %d or later, where a unit's NFTSet= puts its cgroup in the walled set; "
                "nothing walled starts on this machine" % (v if v is not None else "unknown", MIN_SYSTEMD))
            return 1
        # what of the units' other lines holds here, said plainly and kept for status (J14 items 3, 4): neither
        # stops the wall (it still refuses every packet past it); the owner reads what isn't in force
        sb, aa, sa = "+BPF_FRAMEWORK" in feats, apparmor_state(), "-APPARMOR" not in feats
        ps = ptrace_scope()
        fl = inflight_now()
        for line in in_force_lines(sb, aa, sa) + ptrace_lines(ps, aa, sa) + inflight_lines(fl):
            say(line)
        note(socket_bind=sb, apparmor=aa, sd_apparmor=sa, ptrace_scope=ps,
             inflight=list(fl) if isinstance(fl, tuple) else fl)
        return 0
    if what == "loaded" and len(argv) == 1:
        # the wall's own unit, right after nft -f: the table as loaded is kept, then checked as table does
        keep_loaded()
        what, argv = "table", ["table"]
    if what in ("table", "egress") and len(argv) <= 2:
        ok, why = (table if what == "table" else egress)(argv[1] if len(argv) == 2 else None)
        sb, aa, sa = in_force_now()                      # refreshed at each walled unit's start too (J15 item 3)
        note(table=ok, table_why=why, socket_bind=sb, apparmor=aa, sd_apparmor=sa)
        if ok is None:
            say("%s: refused to start (see the broker's DEPLOY.md, The wall)" % why)
            return 1
        if not ok:
            say("%s: refused to start (load it: systemctl restart %s)" % (why, WALL_UNIT))
            return 1
        return 0
    if what == "member" and len(argv) == 2:
        ok, why = check_member(argv[1])
        note(units={argv[1]: ok})
        if not ok:
            say("%s: refused to start" % why)
            return 1
        return 0
    if what == "watch":
        units = argv[1:] or list(WALLED_UNITS)
        before = _last()
        ok, why = table()
        bad = [] if ok or ok is None else [why]
        if ok is None and before.get("watch_said") != why:
            # said once, not every minute: a restart can't mend it, so the wall isn't restarted for it
            say("%s: the wall isn't restarted for this (it can't mend it); units running keep running, and none "
                "starts until the check can run" % why)
        found = {}
        if ok or ok is None:
            got = members() or set()
            for u in units:
                if not active(u):
                    continue
                cg = cgroup_of(u)
                if not cg:
                    continue                             # no cgroup: not running, for this check (J9 item 3)
                found[u] = in_set(cg, got)
                if not found[u]:
                    bad.append("%s is running and its cgroup isn't in the walled set" % u)
        # and what of the units' SocketBind and AppArmor lines holds now, refreshed each minute: the wall's start
        # can run before AppArmor has loaded its profiles at boot (J15 item 3); a change is said once
        sb, aa, sa = in_force_now()
        ps = ptrace_scope()
        if (sb, aa, sa) != (before.get("socket_bind"), before.get("apparmor"), before.get("sd_apparmor", True)):
            for line in in_force_lines(sb, aa, sa) or ["SocketBindDeny/Allow and the AppArmor profile %s now in "
                                                       "force" % PROFILE]:
                say(line)
        if ptrace_lines(ps, aa, sa) and (ps, aa, sa) != (before.get("ptrace_scope"), before.get("apparmor"),
                                                         before.get("sd_apparmor", True)):
            for line in ptrace_lines(ps, aa, sa):
                say(line)
        fl = inflight_now()
        fl = list(fl) if isinstance(fl, tuple) else fl
        if fl != before.get("inflight"):
            for line in inflight_lines(tuple(fl) if isinstance(fl, list) else fl):
                say(line)                                # said once while it stays so
        note(table=ok, table_why=why, units=found, watch_said=why if ok is None else None, socket_bind=sb,
             apparmor=aa, sd_apparmor=sa, ptrace_scope=ps, inflight=fl)
        if bad:
            # loaded again, and every unit that Requires= the wall restarted (its cgroup put back in the set); if the
            # table can't be loaded the wall's unit fails, and those units stop with it
            say("%s: loading the wall again (systemctl restart %s)" % ("; ".join(bad), WALL_UNIT))
            run([SYSTEMCTL, "restart", WALL_UNIT], timeout=120)
            return 1
        return 0 if ok else 1
    say("usage: trigpoint-wall-check systemd | table | member UNIT | watch [UNIT...]")
    return 2


def status_line(unit="trigpoint-broker.service"):
    """What status says of the wall: as root, asked of nft now; otherwise what the last check found (its time)."""
    if os.geteuid() == 0:
        ok, why = table()
        if not ok:
            return "the wall: %s" % why
        cg = cgroup_of(unit)
        got = members() or set()
        sb, aa, sa = in_force_now()
        fl = inflight_now()
        tail = in_force_tail({"socket_bind": sb, "apparmor": aa, "sd_apparmor": sa, "ptrace_scope": ptrace_scope(),
                              "inflight": list(fl) if isinstance(fl, tuple) else fl})
        if not cg:
            return "the wall: loaded; %s isn't running%s" % (unit, tail)
        return "the wall: loaded; %s %s the walled set%s" % (unit, "is in" if in_set(cg, got) else "ISN'T in", tail)
    try:
        with open(os.path.join(STATE_DIR, "state.json")) as f:
            st = json.load(f)
    except PermissionError:
        return "the wall: can't tell as this user (the last check's file isn't readable; root can: trigpoint-wall-check " \
            "table)"
    except (OSError, ValueError):
        return "the wall: can't tell as this user (no check has run; root can: trigpoint-wall-check table)"
    if not isinstance(st, dict):
        return "the wall: can't tell"
    when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(st.get("at") or 0))
    if st.get("table") is None and st.get("table_why"):
        return "the wall: NOT checked when last looked at (%s): %s" % (when, st.get("table_why"))
    if not st.get("table"):
        return "the wall: NOT loaded when last checked (%s): %s" % (when, st.get("table_why") or "")
    m = (st.get("units") or {}).get(unit)
    return "the wall: loaded when last checked (%s); %s %s" % (
        when, unit, "was in the walled set" if m else "WASN'T in the walled set" if m is False else
        "wasn't looked at") + in_force_tail(st)


def in_force_tail(st):
    """What the wall's start found of the units' SocketBind and AppArmor lines (J14 items 3, 4), for status."""
    if "socket_bind" not in st and "apparmor" not in st:
        return "; what the units' SocketBind and AppArmor lines do here wasn't looked at (trigpoint-wall-check systemd)"
    said = in_force_lines(st.get("socket_bind"), st.get("apparmor"), st.get("sd_apparmor", True))
    if "ptrace_scope" in st:
        said = said + ptrace_lines(st.get("ptrace_scope"), st.get("apparmor"), st.get("sd_apparmor", True))
    fl = st.get("inflight")
    said = said + inflight_lines(tuple(fl) if isinstance(fl, list) and len(fl) == 2 else fl
                                 if isinstance(fl, str) else None)
    if not said:
        return "; SocketBindDeny/Allow and the AppArmor profile %s in force" % PROFILE
    return "; " + "; ".join(x.split(":")[0] for x in said)


if __name__ == "__main__":
    sys.exit(main())
