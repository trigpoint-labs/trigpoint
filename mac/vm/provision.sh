#!/bin/bash
# shellcheck disable=SC2015  # "A && B || fail" is meant: either failing fails the check
# SPDX-License-Identifier: Apache-2.0
# The box install, inside the Mac's VM, as root: the door's README ("Install on a fresh Ubuntu 24.04 box, beside the
# daemon"), the hook from the daemon's README, and with the broker broker/DEPLOY.md's "Install, in order". Every
# install line it runs is a function of readme-steps.sh, made from those docs by make_steps.py; this file only orders
# them, checks each step's result before the next, and keeps which steps are done, so it can be run again.
#
#   trigpoint-mac-provision box --agent NAME --model MODEL [--broker] [--openrouter]
#   trigpoint-mac-provision receive-place          the place, log.key and owner.vkey, as a tar on stdin
#   trigpoint-mac-provision daemon | door | broker
#   trigpoint-mac-provision key [--replace]        the model key on stdin, one line (the README's own line reads it)
#   trigpoint-mac-provision state | status | page-link | agent-shell | checks [--spend] | test ID | leak-scan
#   trigpoint-mac-provision propose-list            an import's proposal (JSON) on stdin: one caps decision to sign
#   trigpoint-mac-provision allowlist-add HOST[:PORT] | allowlist-show
#
# trigpoint-vm (on the Mac) runs these over `limactl shell ... sudo`. Its output goes to the terminal and to
# /var/log/trigpoint-mac/provision.log (root's, 0600). It never prints the model key, a token or a pass.
set -uo pipefail
umask 022

LIB=/usr/local/lib/trigpoint-mac
STATE=/var/lib/trigpoint-mac
SETTINGS=/etc/trigpoint-mac/settings
LOGDIR=/var/log/trigpoint-mac
LOG=$LOGDIR/provision.log
KEYFILE=/var/lib/trigpoint-door/anthropic.key
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
export TP_RELEASE_TAR=/root/trigpoint-mac/release.tar

die() { echo "trigpoint-mac: STOP: $*" >&2; exit 1; }
say() { echo "trigpoint-mac: $*"; }

[ "$(id -u)" = 0 ] || die "run as root (sudo)"
[ -r "$LIB/readme-steps.sh" ] || die "$LIB/readme-steps.sh is missing: run trigpoint-vm up again"
# shellcheck source=readme-steps.sh
. "$LIB/readme-steps.sh"

install -d -m 0700 "$STATE" "$STATE/done"
install -d -m 0700 "$LOGDIR"
[ -e "$LOG" ] || install -m 0600 /dev/null "$LOG"

done_() { [ -e "$STATE/done/$1" ]; }
mark() { : > "$STATE/done/$1"; }

load_settings() {
    [ -r "$SETTINGS" ] || die "no settings yet: run 'box' first"
    # shellcheck source=/dev/null
    . "$SETTINGS"
    export TP_AGENT TP_MODEL TP_BROKER TP_OPENROUTER
}

# run one doc block, as a reader would type it (no errexit: the docs' blocks aren't written for it), with its output
# on the terminal and in the log; the step's own check, after it, decides whether the install goes on
run_block() {
    local id=$1 out rc
    out=$(mktemp "$STATE/out.XXXXXX")
    printf '\n== %s %s ==\n' "$(date -u +%FT%TZ)" "$id" >> "$LOG"
    say "running the docs' block $id"
    ( "blk_$id" ) > "$out" 2>&1 < /dev/null
    rc=$?
    cat "$out"
    cat "$out" >> "$LOG"
    if grep -qE '^STOP:|the block above stopped|the move stopped' "$out"; then
        rm -f "$out"
        die "the block $id stopped (its line is above): nothing after it was run"
    fi
    rm -f "$out"
    echo "(block $id: exit $rc)" >> "$LOG"
    return 0
}

# a step: the block(s), then the check; marked done only when the check passes
step() {   # NAME CHECK-FUNCTION BLOCK...
    local name=$1 check=$2
    shift 2
    if done_ "$name"; then say "$name: done before"; return 0; fi
    local b
    for b in "$@"; do run_block "$b"; done
    if ! "$check"; then
        die "step $name: its check doesn't pass ($LAST_WHY). Read the lines above; a fresh VM (trigpoint-vm destroy, then up) starts it again"
    fi
    mark "$name"
    say "$name: done"
}
LAST_WHY=""
why() { LAST_WHY=$*; return 1; }

active() { local u; for u in "$@"; do systemctl is-active --quiet "$u" || { why "$u isn't active"; return 1; }; done; }
wait_for() {   # SECONDS COMMAND...
    local n=$1 i=0; shift
    while ! "$@" >/dev/null 2>&1; do i=$((i + 1)); [ "$i" -ge "$n" ] && return 1; sleep 1; done
}
listens() { grep -q LISTEN < <(ss -ltn "sport = :$1"); }
mode_is() { [ "$(stat -c '%U:%G %a' "$1" 2>/dev/null)" = "$2" ] || why "$1 is $(stat -c '%U:%G %a' "$1" 2>/dev/null), not $2"; }

version_ge() {   # A B: A >= B, dotted numbers
    python3 -I -c 'import sys
a, b = ([int(x) for x in v.split(".")] for v in sys.argv[1:3])
sys.exit(0 if a >= b else 1)' "$1" "$2"
}

# ---- the checks after each step ----

ck_door_1() {
    local u
    for u in trigpoint door agent trigpoint-egress; do id -u "$u" >/dev/null 2>&1 || { why "no user $u"; return 1; }; done
    [ -f /opt/trigpoint/door/README.md ] && [ -L /opt/trigpoint-daemon ] && [ -L /opt/trigpoint-door/src ] \
        || { why "the release isn't at /opt/trigpoint with its links"; return 1; }
    for u in nft git curl node npm python3; do command -v "$u" >/dev/null || { why "$u isn't installed"; return 1; }; done
    ck_agent_unprivileged
}
ck_agent_unprivileged() {
    # the agent's user: in its own group only, never in a group that gives root (sudo, admin, lxd, docker...)
    local g
    g=$(id -nG agent) || { why "no agent user"; return 1; }
    [ "$g" = agent ] || { why "the agent's user is in groups: $g"; return 1; }
    if grep -q 'may run' < <(sudo -n -l -U agent 2>/dev/null); then why "sudo lets the agent's user run something"; return 1; fi
    return 0
}
ck_door_3() {
    active trigpoint-door-wall trigpoint-daemon || return 1
    wait_for 60 test -s /srv/trigpoint-daemon/state/door.token || { why "the daemon made no door.token"; return 1; }
    [ ! -e /root/log.key ] || { why "/root/log.key is still there"; return 1; }
    wait_for 30 listens 781 && wait_for 30 listens 782 || why "the daemon doesn't listen on 781 and 782"
}
ck_door_4a() { mode_is "$KEYFILE" "door:door 600" && mode_is /etc/trigpoint-door/daemon.token "door:door 400"; }
ck_key() { mode_is "$KEYFILE" "door:door 600" && { [ -s "$KEYFILE" ] || why "the key file is empty"; }; }
ck_door_4pass() {
    wait_for 30 listens 784 || { why "the door doesn't listen on 784"; return 1; }
    active trigpoint-door && mode_is /etc/trigpoint/agent/door.env "root:agent 640" \
        && mode_is /etc/trigpoint-door/config.json "root:door 640"
}
ck_door_4b() { sleep 2; active trigpoint-door && listens 784; }
ck_door_4c() {
    [ "$(sysctl -n net.ipv4.tcp_fwmark_accept)" = 1 ] || { why "tcp_fwmark_accept isn't 1"; return 1; }
    mode_is /etc/trigpoint-egress/daemon.token "trigpoint-egress:trigpoint-egress 400" \
        && mode_is /etc/trigpoint/agent/egress.env "root:agent 644" || return 1
    wait_for 30 listens 788 || { why "the egress proxy doesn't listen on 788"; return 1; }
    active trigpoint-egress || return 1
    # with no list signed, a host and the door's address are refused, judged by the daemon through CONNECT (README,
    # Check it's working): "daemon" in place of "not-listed" means the proxy can't ask it
    [ "$(blk_check_1b 2>/dev/null | grep -ci '^< x-trigpoint-why: not-listed')" = 2 ] \
        || why "the daemon didn't refuse an unsigned host and the door's address through the proxy, as the README says"
}
ck_claude() {
    local v
    v=$(claude --version 2>/dev/null | grep -oE '^[0-9]+\.[0-9]+\.[0-9]+' | head -1)
    [ -n "$v" ] || { why "claude --version says nothing: if npm said Claude Code needs a newer Node.js than Ubuntu's, that is the door README's step 5 note"; return 1; }
    [ "$(stat -c %U "$(readlink -f "$(command -v claude)")")" = root ] || { why "claude isn't root's"; return 1; }
    version_ge "$v" 2.1.295 || why "Claude Code $v is older than 2.1.295, which the hook needs to fail closed"
}
ck_hook() {
    mode_is /etc/claude-code/managed-settings.json "root:root 644" || return 1
    python3 -I -c 'import json, sys; s = json.load(open(sys.argv[1])); sys.exit(0 if s.get("allowManagedHooksOnly") else 1)' \
        /etc/claude-code/managed-settings.json || why "managed-settings.json isn't the daemon's settings"
}
ck_mac_glue() { [ -r "$LIB/agent-shell.rc" ]; }

# with the broker
ck_b_users() {
    local u; for u in trigpoint-tools trigpoint-tools-github trigpoint-tools-slack; do
        id -u "$u" >/dev/null 2>&1 || { why "no user $u"; return 1; }; done
    [ "$(passwd -S agent | awk '{print $2}')" = L ] || { why "the agent's user has a password"; return 1; }
    ck_agent_unprivileged
}
ck_b_root() {
    [ -L /opt/trigpoint-broker ] || { why "no /opt/trigpoint-broker link"; return 1; }
    mode_is /etc/trigpoint-broker/broker.json "root:trigpoint-tools 640" && apt-config dump >/dev/null
}
ck_b_core() { [ "$(sysctl -n net.ipv4.tcp_fwmark_accept)" = 1 ] || why "tcp_fwmark_accept isn't 1"; }
ck_b_wall() {
    nft list table inet trigpoint >/dev/null 2>&1 || { why "the broker's wall isn't loaded"; return 1; }
    ! nft list table inet trigpoint_door_wall >/dev/null 2>&1 || { why "the door's wall is still loaded"; return 1; }
    if aa-enabled >/dev/null 2>&1; then
        grep -qx 'trigpoint-walled (enforce)' /sys/kernel/security/apparmor/profiles || { why "the AppArmor profile isn't loaded"; return 1; }
    fi
    active trigpoint-wall trigpoint-daemon
}
ck_b_squid() { active squid && listens 785; }
ck_b_daemon() { active trigpoint-daemon && listens 781; }
ck_b_tokens() {
    mode_is /srv/trigpoint-tools/broker.token "trigpoint-tools:root 400" || mode_is /srv/trigpoint-tools/broker.token "trigpoint-tools:trigpoint-tools 400" || return 1
    mode_is /etc/trigpoint/agent/tools.token "root:agent 440" && mode_is /etc/trigpoint/runner.token "root:root 400"
}
ck_b_broker() { wait_for 30 listens 783 || { why "the broker doesn't listen on 783"; return 1; }; active trigpoint-broker; }
ck_b_pass() { mode_is /etc/trigpoint/agent/broker.pass "root:agent 440"; }
ck_b_door() { wait_for 30 listens 784 || { why "the door doesn't listen on 784"; return 1; }; active trigpoint-door; }
ck_b_egress() {
    wait_for 30 listens 788 || { why "the egress proxy doesn't listen on 788"; return 1; }
    active trigpoint-egress || return 1
    grep -q '^Requires=trigpoint-wall.service' < <(systemctl cat trigpoint-egress) || why "the egress proxy's unit isn't the broker's wall's"
}
ck_b_claude() {
    ck_claude || return 1
    [ -s /etc/claude-code/managed-mcp.json ] && [ -s /etc/claude-code/managed-settings.json ] || why "Claude Code's managed files aren't both there"
}
ck_b_agent_unit() {
    grep -q "/a/$TP_AGENT/main" /etc/systemd/system/agent.service && ! grep -q 'MODEL-ID' /etc/systemd/system/agent.service \
        || why "agent.service still names AGENT or MODEL-ID"
}
ck_true() { return 0; }

# ---- Mac-side additions (not the docs'): the agent's shell, and the terminal it opens ----

mac_glue() {
    install -d -m 0755 "$LIB"
    cat > "$LIB/agent-shell.rc.new" <<'EOF'
# The agent's shell, opened by `trigpoint-vm shell` (root's file). Claude Code here reaches its model only through the
# door, with the door's pass from door.env, and outside hosts only through the allowlist's egress proxy (egress.env);
# it is the door README's step 5 run, in a terminal.
[ -r ~/.bashrc ] && . ~/.bashrc
set -a; . /etc/trigpoint/agent/door.env; [ -r /etc/trigpoint/agent/egress.env ] && . /etc/trigpoint/agent/egress.env; set +a
. /etc/trigpoint-mac/settings
# the door README's step 5: the models and the output cap held to what the door lets through (its per_call_out)
export ANTHROPIC_MODEL="$TP_MODEL" ANTHROPIC_SMALL_FAST_MODEL="$TP_MODEL" ANTHROPIC_DEFAULT_HAIKU_MODEL="$TP_MODEL" \
    CLAUDE_CODE_SUBAGENT_MODEL="$TP_MODEL" CLAUDE_CODE_MAX_OUTPUT_TOKENS=8000 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
unset TP_AGENT TP_MODEL TP_BROKER TP_OPENROUTER
PS1='agent@trigpoint-vm:\w\$ '
EOF
    chmod 0644 "$LIB/agent-shell.rc.new" && mv -f "$LIB/agent-shell.rc.new" "$LIB/agent-shell.rc"
    # a process of the agent's can't push keystrokes into the owner's terminal it was started from (TIOCSTI), where
    # the kernel has the switch; sudo also gives the agent's shell a terminal of its own (use_pty)
    if [ -e /proc/sys/dev/tty/legacy_tiocsti ]; then
        echo 'dev.tty.legacy_tiocsti = 0' > /etc/sysctl.d/61-trigpoint-mac.conf
        sysctl -q -w dev.tty.legacy_tiocsti=0
    fi
    return 0
}

# ---- subcommands ----

cmd_box() {
    local agent=my-agent model=claude-sonnet-5-5 broker=0 openrouter=0
    while [ $# -gt 0 ]; do
        case $1 in
            --agent) agent=$2; shift 2;;
            --model) model=$2; shift 2;;
            --broker) broker=1; shift;;
            --openrouter) openrouter=1; shift;;
            *) die "box: unknown option $1";;
        esac
    done
    [[ $agent =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]] || die "the agent's name is lowercase letters, digits and -, at most 32"
    [[ $model =~ ^[A-Za-z0-9][A-Za-z0-9._/:-]{0,99}$ ]] || die "the model's name holds a character it can't"
    if [ "$broker" = 1 ] && [ ! -f /opt/trigpoint/broker/DEPLOY.md ] && [ -e /opt/trigpoint ]; then
        die "--broker: this release has no broker/"
    fi
    install -d -m 0755 /etc/trigpoint-mac
    local want
    want=$(printf 'TP_AGENT=%s\nTP_MODEL=%s\nTP_BROKER=%s\nTP_OPENROUTER=%s\n' "$agent" "$model" "$broker" "$openrouter")
    if [ -e "$SETTINGS" ]; then
        [ "$(cat "$SETTINGS")" = "$want" ] || die "this VM was set up with other settings ($(tr '\n' ' ' < "$SETTINGS")): use the same flags, or destroy it and start again"
    else
        printf '%s\n' "$want" > "$SETTINGS.new" && chmod 0644 "$SETTINGS.new" && mv -f "$SETTINGS.new" "$SETTINGS"
    fi
    load_settings
    [ -s "$TP_RELEASE_TAR" ] || done_ door_1 || die "no release at $TP_RELEASE_TAR"
    step door_1 ck_door_1 door_1
    if [ "$TP_BROKER" = 1 ] && [ ! -f /opt/trigpoint/broker/DEPLOY.md ]; then die "--broker: this release has no broker/"; fi
    if ! done_ mac_glue; then mac_glue; ck_mac_glue && mark mac_glue; fi
}

cmd_receive_place() {
    load_settings
    if done_ door_3; then cat > /dev/null; say "the place is in already: nothing changed"; return 0; fi
    local d
    install -d -m 0700 /root/trigpoint-mac
    d=$(mktemp -d /root/trigpoint-mac/in.XXXXXX)
    tar -x --no-same-owner -C "$d" -f - || die "the place didn't come through whole"
    [ -d "$d/place" ] && [ -s "$d/keys/log.key" ] && [ -s "$d/keys/owner.vkey" ] || die "the tar lacks place/, keys/log.key or keys/owner.vkey"
    [ ! -e "$d/keys/owner.key" ] || { shred -u "$d/keys/owner.key"; die "the owner key came with it: it was shredded here, and never goes to the box"; }
    cp -aT "$d/place" /root/place
    install -m 0600 -o root -g root "$d/keys/log.key" /root/log.key
    install -m 0644 -o root -g root "$d/keys/owner.vkey" /root/owner.vkey
    shred -u "$d/keys/log.key"
    say "the place, log.key and owner.vkey are in /root, as the door's README step 2 says"
}

cmd_daemon() {
    load_settings
    done_ door_3 || [ -d /root/place ] || die "no place in /root: trigpoint-vm sends it first"
    step door_3 ck_door_3 door_3
    step door_4a ck_door_4a door_4a
}

cmd_key() {
    load_settings
    local replace=0
    [ "${1:-}" = --replace ] && replace=1
    done_ door_4a || die "the door's folder isn't made yet"
    if [ -s "$KEYFILE" ] && [ "$replace" = 0 ]; then
        cat > /dev/null
        say "the door's key file holds a key already: nothing changed"
        return 0
    fi
    # the README's own line, reading the key from this command's input (never a file, an argument or the log)
    blk_door_4key
    ck_key || die "the key step: $LAST_WHY"
    mark key
    say "the model key is in the door's key file (door:door, 0600)"
    if [ "$replace" = 1 ] && systemctl is-active --quiet trigpoint-door; then systemctl restart trigpoint-door; fi
}

cmd_door() {
    load_settings
    done_ key || die "no model key yet"
    step door_4pass ck_door_4pass door_4pass
    if [ "$TP_OPENROUTER" = 1 ]; then step door_4b ck_door_4b door_4b; fi
    step door_4c ck_door_4c door_4c
    if [ "$TP_BROKER" = 0 ]; then
        step door_5 ck_claude door_5npm
        step hook ck_hook hook
        mark complete
        say "the box install is done (without the broker)"
    fi
}

write_broker_config() {
    install -m 0640 -o root -g trigpoint-tools /dev/null /etc/trigpoint-broker/broker.json.new
    # the doc's config, with "account" left out (optional: the owner adds the login's own GitHub name, then pins)
    blk_b_config | python3 -I -c 'import json, sys
c = json.load(sys.stdin)
c["upstreams"]["github"].pop("account", None)
json.dump(c, sys.stdout, indent=1)
sys.stdout.write("\n")' > /etc/trigpoint-broker/broker.json.new \
        && mv -f /etc/trigpoint-broker/broker.json.new /etc/trigpoint-broker/broker.json
}

cmd_broker() {
    load_settings
    [ "$TP_BROKER" = 1 ] || die "this VM was set up without the broker"
    done_ door_4pass || die "the door's README steps 1 to 4 come first"
    step b1_users ck_b_users b_users b_cron
    if ! done_ b2_root; then run_block b_links; write_broker_config; fi
    step b2_root ck_b_root b_apt_hook
    step b3_core ck_b_core b_core
    step b4_wall ck_b_wall b_wall_before b_wall b_apparmor b_handover b_handover_check
    step b5_squid ck_b_squid b_squid
    step b7_daemon ck_b_daemon d_unit
    step b8_tokens ck_b_tokens b_broker_token d_agent_side d_runner_token
    step b9_broker ck_b_broker b_unit b_start
    step b10_pass ck_b_pass b_pass
    step b11_door ck_b_door d_door_release d_door_token d_door_unit
    step b11e_egress ck_b_egress d_egress_unit
    step b12_claude ck_b_claude door_5npm d_cc_settings
    if ! done_ b13_agent; then
        run_block d_agent_unit
        sed -i "s|/a/AGENT/main|/a/$TP_AGENT/main|; s|MODEL-ID|$TP_MODEL|g" /etc/systemd/system/agent.service
        systemctl daemon-reload
    fi
    step b13_agent ck_b_agent_unit
    step b14_dropins ck_true b_upgrade
    mark complete
    say "the box install is done, with the broker. Left to you, the owner (README, On a Mac): the tool list, signed on"
    say "the local page; GitHub's server program; each login and its pin (broker/DEPLOY.md, steps 2, 6 and 10)"
}

cmd_state() {
    local s=""
    for n in door_1 door_3 door_4a key door_4pass complete; do done_ "$n" && s="$s $n"; done
    echo "done:${s:- none}"
    [ -r "$SETTINGS" ] && tr '\n' ' ' < "$SETTINGS" && echo
    return 0
}

cmd_status() {
    load_settings
    cmd_state
    local units="trigpoint-daemon trigpoint-door"
    if [ "$TP_BROKER" = 1 ]; then units="trigpoint-wall $units trigpoint-egress trigpoint-broker squid"; else units="trigpoint-door-wall $units trigpoint-egress"; fi
    for u in $units; do printf '%-22s %s\n' "$u" "$(systemctl is-active "$u")"; done
    printf '%-22s %s\n' "claude" "$(claude --version 2>/dev/null || echo 'not installed')"
}

# ---- the allowlist (the daemon's README, The allowlist) ----
TPD=/opt/trigpoint-daemon/bin/trigpoint-daemon
TPD_STATE=/srv/trigpoint-daemon/state

cmd_propose_list() {
    # an import's proposal, made on the Mac from the Mac's own folders: only its lines to add are taken (hosts and
    # ports, and their fields), and where each came from (at most five places a line, shown beside it on the page,
    # with a "tick all from" button for each file, grouped by each file's id from the Mac's import, which has its
    # whole name): every line starts unticked there. The daemon's command trims what it sends to what the daemon takes,
    # in turn across the files (round 8 review, L4: the same trimming as on the box, not a refusal past 4,096 lines)
    local f rc
    done_ door_3 || die "the daemon isn't installed yet"
    f=$(mktemp "$STATE/list.XXXXXX")
    if ! python3 -I -c 'import hashlib, json, sys
def c(x):
    return x if len(x) <= 1024 else x[:1008] + "...#" + hashlib.sha256(x.encode("utf-8", "surrogatepass")).hexdigest()[:12]
j = json.load(sys.stdin)
a = j.get("add") if isinstance(j, dict) else None
if not isinstance(a, dict) or not a or len(a) > 200000 or not all(isinstance(k, str) and isinstance(v, dict) for k, v in a.items()):
    sys.exit("not an import'"'"'s proposal (its --json file)")
s = j.get("sources") if isinstance(j.get("sources"), dict) else {}
s = {k: [c(x) for x in v[:5] if isinstance(x, str)] for k, v in s.items() if k in a and isinstance(v, list)}
o = j.get("origins") if isinstance(j.get("origins"), dict) else {}
i = j.get("origin_ids") if isinstance(j.get("origin_ids"), dict) else {}
i = {k: [x for x in v[:5] if isinstance(x, str) and len(x) == 32] for k, v in i.items() if k in o and isinstance(v, list)}
o = {k: [c(x) for x in v[:5] if isinstance(x, str)] for k, v in o.items() if k in a and isinstance(v, list)}
r = j.get("origin_rank") if isinstance(j.get("origin_rank"), dict) else {}
r = {k: v for k, v in r.items() if isinstance(k, str) and type(v) is int}
json.dump({"add": a, "sources": s, "origins": o, "origin_ids": i, "origin_rank": r}, open(sys.argv[1], "w"))' "$f"; then rm -f "$f"; die "that isn't an import's proposal"; fi
    "$TPD" allowlist propose "$f" --state "$TPD_STATE"; rc=$?
    rm -f "$f"
    return $rc
}

cmd_allowlist_add() {
    done_ door_3 || die "the daemon isn't installed yet"
    [ $# = 1 ] || die "allowlist-add HOST[:PORT]"
    "$TPD" allowlist add "$1" --state "$TPD_STATE"
}

cmd_allowlist_show() {
    done_ door_3 || die "the daemon isn't installed yet"
    "$TPD" allowlist show --state "$TPD_STATE"
}

cmd_page_link() {
    local i out rc st
    done_ door_3 || die "the daemon isn't installed yet"
    # The daemon's unit reads active as soon as its process starts (systemd's simple type), a second or more before
    # it answers on its port; open, asked in that time, says the daemon isn't running. So: ask again, once a second,
    # for up to 30 seconds, while the unit is active or starting; any other answer is given at once.
    for i in $(seq 1 30); do
        out=$(runuser -u trigpoint -- env TRIGPOINT_DISC=/opt/trigpoint-disc /opt/trigpoint-daemon/bin/trigpoint-daemon \
            open --state /srv/trigpoint-daemon/state 2>&1); rc=$?
        [ $rc = 0 ] && { printf '%s\n' "$out"; return 0; }
        case $out in *"isn't running"*) ;; *) break;; esac
        st=$(systemctl is-active trigpoint-daemon 2>/dev/null)
        case $st in active|activating|reloading) ;; *) break;; esac
        [ "$i" = 30 ] || sleep 1
    done
    printf '%s\n' "$out" >&2
    return "$rc"
}

cmd_agent_shell() {
    done_ complete || die "the install isn't done yet: trigpoint-vm up"
    cd /home/agent || exit 1
    # sudo, not runuser: sudo gives the agent's shell a terminal of its own (use_pty), apart from the owner's
    exec sudo -u agent -H bash --rcfile "$LIB/agent-shell.rc" -i
}

cmd_test() {
    load_settings
    local id=${1:-}
    case $id in
        check_1|check_2|check_4|check_5|check_7|check_8|door_5run|door_4b_call|check_3) ;;
        *) die "test: no such check";;
    esac
    MODEL=$TP_MODEL "blk_$id"
}

cmd_leak_scan() {
    # reads stdin; says whether the model key, or any 16 characters of it in a row, is in it. Never prints the key.
    python3 -I -c 'import sys
key = open(sys.argv[1], "rb").read().strip()
data = sys.stdin.buffer.read()
if not key:
    print("leak-scan: the door holds no key to look for"); sys.exit(2)
w = 16 if len(key) >= 16 else len(key)
hit = key in data or any(key[i:i + w] in data for i in range(len(key) - w + 1))
print("leak-scan: %s (%d bytes looked at)" % ("FOUND a piece of the model key" if hit else "no piece of the model key", len(data)))
sys.exit(1 if hit else 0)' "$KEYFILE"
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
    box) cmd_box "$@";;
    receive-place) cmd_receive_place;;
    daemon) cmd_daemon;;
    key) cmd_key "$@";;
    door) cmd_door;;
    broker) cmd_broker;;
    state) cmd_state;;
    status) cmd_status;;
    page-link) cmd_page_link;;
    agent-shell) cmd_agent_shell;;
    checks) exec bash "$LIB/vm-checks.sh" "$@";;
    test) cmd_test "$@";;
    leak-scan) cmd_leak_scan;;
    propose-list) cmd_propose_list;;
    allowlist-add) cmd_allowlist_add "$@";;
    allowlist-show) cmd_allowlist_show;;
    *) die "usage: trigpoint-mac-provision box|receive-place|daemon|key|door|broker|state|status|page-link|agent-shell|checks|test|leak-scan";;
esac
