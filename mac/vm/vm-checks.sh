#!/bin/bash
# shellcheck disable=SC2015,SC2012,SC2001  # pass and info always return 0, so "A && pass || fail" is if-then-else
# SPDX-License-Identifier: Apache-2.0
# The Mac VM's checks, inside the VM, as root: nothing of the Mac's in sight, the agent's user without sudo and
# without the model key, its network as the wall allows and no further, and the door README's "Check it's working".
#
#   trigpoint-mac-provision checks [--spend] [--project PATH] [--mac-home PATH]
#
# One line a check: PASS, FAIL or INFO, then what it found. Exit 1 when any check fails. --spend adds the README's
# model calls (a few tokens on the owner's key). It never prints the model key, a token or a pass.
set -uo pipefail

# Two judgements, as functions a test runs without a VM: vm-checks.sh --judge claude_run_verdict RC < OUTPUT, or
# --judge beyond_loopback < SS_LINES. The Mac test on a real Mac once passed a refused run and failed a loopback stub.
claude_run_verdict() {   # RC, then Claude Code's output on stdin: one line, PASS or FAIL, then what it found
    # Claude Code exits 0 when the door refuses a call too (the refusal comes back as the answer's text), so the
    # answer is read: the door's line fails, and the model's must say ok
    local rc=$1 out
    out=$(cat)
    if [ "$rc" != 0 ]; then echo "FAIL claude -p as the agent's user: exit $rc: $(echo "$out" | tail -2 | head -c 300)"
    elif grep -qE 'did not send this call to the model|^\[trigpoint(-door)?\] ' <<< "$out"; then
        echo "FAIL the door refused Claude Code's call (README step 5): $(echo "$out" | grep -m1 -E 'did not send|^\[trigpoint' | head -c 300)"
    elif grep -qiE '(^|[^a-z])ok(ay)?([^a-z]|$)' <<< "$out"; then
        echo "PASS Claude Code ran as the agent's user through the door, and the model answered: $(echo "$out" | tail -1 | head -c 80)"
    else echo "FAIL Claude Code ran (exit 0) but its answer has no ok in it: $(echo "$out" | tail -2 | head -c 300)"; fi
}
beyond_loopback() {   # ss -ltnH's lines on stdin: the addresses listened on beyond the loopback (ssh's port aside)
    # the loopback: 127.0.0.0/8, ::1, and any address held to the loopback device (ss writes 127.0.0.53%lo:53 for
    # systemd-resolved's stub)
    awk '{print $4}' | grep -vE '%lo:[0-9]+$' \
        | grep -vE '^(127\.[0-9]+\.[0-9]+\.[0-9]+|\[::1\]|\[::ffff:127\.[0-9]+\.[0-9]+\.[0-9]+\]):[0-9]+$' | grep -vE ':22$' | tr '\n' ' '
    return 0
}
if [ "${1:-}" = --judge ]; then
    case ${2:-} in claude_run_verdict|beyond_loopback) shift; "$@"; exit $?;; esac
    echo "vm-checks: --judge claude_run_verdict RC | beyond_loopback" >&2; exit 2
fi

LIB=/usr/local/lib/trigpoint-mac
TPD_BIN=/opt/trigpoint-daemon/bin/trigpoint-daemon
# shellcheck source=readme-steps.sh
. "$LIB/readme-steps.sh"
# shellcheck source=/dev/null
. /etc/trigpoint-mac/settings
spend=0 project="" machome=""
while [ $# -gt 0 ]; do
    case $1 in
        --spend) spend=1; shift;;
        --project) project=$2; shift 2;;
        --mac-home) machome=$2; shift 2;;
        *) echo "vm-checks: unknown option $1" >&2; exit 2;;
    esac
done
fails=0
pass() { echo "PASS $1: $2"; }
fail() { echo "FAIL $1: $2"; fails=$((fails + 1)); }
info() { echo "INFO $1: $2"; }
as_agent() { runuser -u agent -- "$@"; }
code() {   # the HTTP status the agent's user gets, or 000 when nothing answers
    as_agent curl -s -m "${2:-5}" -o /dev/null -w '%{http_code}' "$1" 2>/dev/null || true
}

# --- 1. nothing of the Mac's in the VM ---
shared=$(awk '$3 ~ /^(virtiofs|9p|fuse\.sshfs|sshfs|nfs|nfs4|cifs|smb3|fuse)$/ {print $2" ("$3")"}' /proc/mounts)
if [ -z "$project" ]; then
    [ -z "$shared" ] && pass mounts "no folder of the Mac's is mounted (no virtiofs, 9p, sshfs, NFS or SMB mount)" \
        || fail mounts "mounted from outside: $(echo "$shared" | tr '\n' ' ')"
else
    others=$(echo "$shared" | grep -v "^$project " || true)
    [ -z "$others" ] && info mounts "only the project folder is shared: $project" || fail mounts "more than the project folder: $(echo "$shared" | tr '\n' ' ')"
fi
for p in /Users /Volumes /private; do
    [ ! -e "$p" ] && pass "no-$p" "$p isn't in the VM" || fail "no-$p" "$p is in the VM"
done
if [ -n "$machome" ]; then
    [ ! -e "$machome" ] && pass no-mac-home "the Mac's home folder path isn't in the VM" || fail no-mac-home "the Mac's home folder path is in the VM"
fi
if [ -d /mnt/lima-cidata ]; then
    if grep -rlsE 'PRIVATE KEY|PRIVATE\+KEY' /mnt/lima-cidata >/dev/null; then fail cidata "Lima's setup disc holds private key material"
    else info cidata "Lima's setup disc (/mnt/lima-cidata, which the agent can read) holds: $(ls /mnt/lima-cidata | tr '\n' ' ')"; fi
fi
proxyenv=$(grep -rlsiE '^(export )?(https?|all|no)_proxy=' /etc/environment /mnt/lima-cidata/param.env 2>/dev/null | tr '\n' ' ')
[ -z "$proxyenv" ] && pass proxy-env "no proxy settings were copied in from the Mac" || info proxy-env "proxy settings in: $proxyenv"

# --- 2. the agent's user: not Lima's, no sudo, no key ---
limauser=$(getent passwd | awk -F: '$3 >= 500 && $3 < 60000 && $1 != "agent" && $7 !~ /nologin|false/ {print $1}' | head -1)
info lima-user "Lima's own user here is ${limauser:-none found}: the owner's side, with sudo"
[ "$limauser" != agent ] && pass not-lima-user "the agent's user isn't Lima's default user" || fail not-lima-user "the agent's user is Lima's"
g=$(id -nG agent)
[ "$g" = agent ] && pass agent-groups "the agent's user is in its own group only" || fail agent-groups "the agent's user is in: $g"
if grep -q 'may run' < <(sudo -n -l -U agent 2>/dev/null); then fail sudo-policy "sudo lets the agent's user run something"
else pass sudo-policy "sudo's policy lets the agent's user run nothing"; fi
if as_agent sudo -n true >/dev/null 2>&1; then fail sudo "the agent's user ran sudo"
else pass sudo "the agent's user can't use sudo"; fi
if grep -rqsE '^[[:space:]]*agent[[:space:]]' /etc/sudoers /etc/sudoers.d; then fail sudoers "a sudoers line names the agent"
else pass sudoers "no sudoers line names the agent"; fi
[ "$(passwd -S agent | awk '{print $2}')" = L ] && pass agent-password "the agent's user has no password (locked)" \
    || info agent-password "the agent's user's password state: $(passwd -S agent | awk '{print $2}')"
out=$(blk_check_2 2>&1)
if grep -q 'refused, as it should be' <<< "$out" && grep -qE '^-rw------- 1 door door ' <<< "$out"; then
    pass key-file "the key file is -rw------- door door, and the agent's user can't read it (README, Check it's working)"
else
    fail key-file "the README's check said: $(echo "$out" | sed -n 1p | cut -c1-60) ..."
fi
if as_agent test -r /srv/trigpoint-daemon/log.key || as_agent ls /srv/trigpoint-daemon/state >/dev/null 2>&1; then
    fail daemon-files "the agent's user can reach the daemon's log key or state"
else pass daemon-files "the agent's user can't reach the daemon's log key or state"; fi

# --- 3. the agent's network: the wall ---
c=$(code http://127.0.0.1:784/); [ "$c" != 000 ] && pass wall-door "the agent reaches the door, 784 (HTTP $c)" || fail wall-door "the agent can't reach the door"
c=$(code http://127.0.0.1:782/); [ "$c" != 000 ] && pass wall-agent-port "the agent reaches the daemon's agent port, 782 (HTTP $c)" || fail wall-agent-port "the agent can't reach 782"
c=$(code http://127.0.0.1:788/); [ "$c" != 000 ] && pass egress-port "the agent reaches the allowlist's egress proxy, 788 (HTTP $c)" || fail egress-port "the agent can't reach the egress proxy"
# through CONNECT (HTTPS), so the daemon judges each: "not-listed" is its answer; "daemon" (it can't be asked) fails
out=$(blk_check_1b 2>&1)
[ "$(grep -ci '^< x-trigpoint-why: not-listed' <<< "$out")" = 2 ] && pass egress-refuses "the daemon refuses, through the proxy, a host the allowlist doesn't name and the door's address (README, Check it's working)" \
    || fail egress-refuses "the proxy's answers: $(echo "$out" | tr '\r\n' '  ' | head -c 200)"
out=$(as_agent curl -sv -m 10 --noproxy '' -x http://127.0.0.1:788 https://127.0.0.1:784/ -o /dev/null 2>&1 | grep -i '^< x-trigpoint-why')
grep -qi '^< x-trigpoint-why: not-listed' <<< "$out" && pass egress-door "the proxy won't carry the agent to the door, or anything on this machine (the daemon refused it)" \
    || fail egress-door "the proxy's answer for 127.0.0.1:784: $(echo "$out" | head -c 200)"
c=$(runuser -u trigpoint-egress -- curl -s -m 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:781/ 2>/dev/null || true)
[ "$c" = 000 ] && pass egress-user-page "the proxy's own user can't reach the local page, 781" || fail egress-user-page "the proxy's user reached 781 (HTTP $c)"
c=$(runuser -u trigpoint-egress -- curl -s -m 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:784/ 2>/dev/null || true)
[ "$c" = 000 ] && pass egress-user-door "the proxy's own user can't reach the door, 784" || fail egress-user-door "the proxy's user reached 784 (HTTP $c)"
info allowlist "$("$TPD_BIN" allowlist show --state /srv/trigpoint-daemon/state 2>&1 | head -1)"
c=$(code http://127.0.0.1:781/ 3); [ "$c" = 000 ] && pass wall-page "the agent can't reach the local page, 781" || fail wall-page "the agent reached 781 (HTTP $c)"
c=$(code https://example.com/); [ "$c" = 000 ] && pass wall-internet "the agent can't reach https://example.com" || fail wall-internet "the agent reached example.com (HTTP $c)"
c=$(code http://1.1.1.1/); [ "$c" = 000 ] && pass wall-ip "the agent can't reach an address on the Internet (1.1.1.1)" || fail wall-ip "the agent reached 1.1.1.1 (HTTP $c)"
gw=$(ip -4 route show default | awk '{print $3; exit}')
if [ -n "$gw" ]; then
    c=$(code "http://$gw:22/" 3); [ "$c" = 000 ] && pass wall-mac "the agent can't reach the Mac through the VM's gateway ($gw)" || fail wall-mac "the agent reached $gw (HTTP $c)"
fi
if as_agent python3 -I -c 'import socket, sys; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01", ("127.0.0.53", 53)); s.recv(512)' >/dev/null 2>&1; then
    fail wall-dns "the agent's own DNS packets get an answer"
else pass wall-dns "the agent's own DNS packets get no answer"; fi
if as_agent getent hosts example.com >/dev/null 2>&1; then
    info dns-relay "a name the agent asks the system's resolver for is still looked up (systemd-resolved asks for it, as its own user): the wall doesn't hold that relay on this install; with the broker, agent.service closes it"
fi
if [ "$TP_BROKER" = 1 ]; then
    c=$(code http://127.0.0.1:783/mcp); [ "$c" = 401 ] && pass wall-broker "the broker answers the agent 401 without its pass" || fail wall-broker "the broker answered $c"
    c=$(code http://127.0.0.1:785/ 3); [ "$c" = 000 ] && pass wall-proxy "the agent can't reach the egress proxy, 785" || fail wall-proxy "the agent reached 785 (HTTP $c)"
    info wall-counter "$(nft list counter inet trigpoint agent_refused 2>/dev/null | grep -o 'packets [0-9]*')"
else
    info wall-counter "$(nft list table inet trigpoint_door_wall 2>/dev/null | grep -o 'counter packets [0-9]*' | head -1)"
fi

# --- 4. what listens, the journal, the units (README, Check it's working) ---
open=$(ss -ltnH | beyond_loopback)
[ -z "$open" ] && pass listen "everything but ssh listens on the loopback only" || fail listen "listening beyond the loopback: $open"
n=$(journalctl -u trigpoint-daemon --no-pager 2>/dev/null | grep -c 'open?t=' || true)
[ "$n" = 0 ] && pass journal "the daemon's journal holds no page link" || fail journal "the daemon's journal holds $n page links"
if [ "$TP_BROKER" = 1 ]; then units="trigpoint-wall trigpoint-daemon trigpoint-door trigpoint-egress trigpoint-broker squid"
else units="trigpoint-door-wall trigpoint-daemon trigpoint-door trigpoint-egress"; fi
bad=""; for u in $units; do systemctl is-active --quiet "$u" || bad="$bad $u"; done
[ -z "$bad" ] && pass units "active: $units" || fail units "not active:$bad"
if [ "$TP_BROKER" = 0 ]; then
    out=$(blk_check_1 2>&1); echo "$out" | sed 's/^/  | /'
fi
out=$(blk_check_4 2>&1); rc=$?
[ $rc = 0 ] && pass door-log "the door's log verifies from the start (README)" || fail door-log "trigpoint-door verify: exit $rc: $(echo "$out" | tail -1 | cut -c1-120)"
v=$(claude --version 2>/dev/null | head -1)
[ -n "$v" ] && pass claude "Claude Code $v, root's" || fail claude "Claude Code isn't installed"
[ -s /etc/claude-code/managed-settings.json ] && pass hook "the managed settings (the hook, allowManagedHooksOnly) are root's" || fail hook "no managed settings"
info tiocsti "dev.tty.legacy_tiocsti = $(sysctl -n dev.tty.legacy_tiocsti 2>/dev/null || echo 'not on this kernel')"
info ptrace "kernel.yama.ptrace_scope = $(sysctl -n kernel.yama.ptrace_scope 2>/dev/null); AppArmor $(aa-enabled 2>/dev/null || echo no)"

# --- 5. model calls through the door (README), on the owner's key ---
if [ "$spend" = 1 ]; then
    MODEL=$TP_MODEL
    out=$(MODEL=$TP_MODEL blk_check_3 2>&1)
    if grep -q '"type": *"message"' <<< "$out"; then pass model-call "one call from the agent's user through the door: the model answered"
    else fail model-call "the door's answer: $(echo "$out" | head -c 300)"; fi
    out=$(MODEL=$TP_MODEL blk_door_5run 2>&1); rc=$?
    v=$(printf '%s\n' "$out" | claude_run_verdict "$rc")
    case $v in PASS*) pass claude-run "${v#PASS }";; *) fail claude-run "${v#FAIL }";; esac
    if [ "$TP_OPENROUTER" = 1 ]; then
        out=$(MODEL=$TP_MODEL blk_door_4b_call 2>&1)
        grep -q '"choices"' <<< "$out" && pass openai-route "one OpenAI-shaped call through the door (README step 4b): answered" \
            || fail openai-route "the door's answer: $(echo "$out" | head -c 300)"
    fi
fi

echo "vm-checks: $fails failed"
[ "$fails" = 0 ]
