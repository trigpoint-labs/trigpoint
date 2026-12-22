#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The test of mac/trigpoint-vm on a real Mac, in one go: up (with its own questions and the hidden key prompt), then
# every check of README.md "On a Mac", each as a plain command, into a results folder of plain text files.
#
#   bash mac/test-on-a-mac.sh [--broker] [--fresh | --reuse] [--openrouter] [--model=MODEL]   (or a copy, beside a release)
#
# A test VM from an earlier run holds that run's install, and up changes nothing done: --fresh takes it away first
# (Lima keeps the Ubuntu image in its cache), --reuse checks it as it is. With neither, the test stops.
# It makes a VM named trigpoint-test (its owner folder ~/trigpoint-owner/trigpoint-test, outside the results), and
# makes two model calls through the door on your key (a few tokens). Results: ~/trigpoint-test/results/ (or
# $TRIGPOINT_TEST_DIR/results/). Nothing in them holds the model key: the last check looks for it, inside the VM.
# Written for the bash macOS ships (3.2).
set -u

# What Lima listens on beyond its own: lsof -nP -iTCP -sTCP:LISTEN's lines on stdin, Lima's own loopback ports as
# arguments (its ssh port, its host resolver's). Prints each other address Lima or its ssh listens on, 781 aside.
# (bash test-on-a-mac.sh --judge-ports PORT... runs only this, for the tests.)
lima_ports_beyond() {
    local own=" $* " a
    awk '/limactl|ssh/ {print $9}' | sort -u | while read -r a; do
        case $a in *:781) continue;; esac
        case $a in
            127.0.0.1:*|\[::1\]:*|localhost:*) case $own in *" ${a##*:} "*) continue;; esac;;
        esac
        printf '%s ' "$a"
    done
    return 0
}
if [ "${1:-}" = --judge-ports ]; then shift; lima_ports_beyond "$@"; exit 0; fi

T=${TRIGPOINT_TEST_DIR:-$HOME/trigpoint-test}
R=$T/results
NAME=trigpoint-test
OWNER=$HOME/trigpoint-owner/$NAME
P=/usr/local/sbin/trigpoint-mac-provision
BROKER=""
FRESH=0
REUSE=0
UPFLAGS=""
for a in "$@"; do
    case $a in
        --broker) BROKER=--broker;;
        --fresh) FRESH=1;;
        --reuse) REUSE=1;;
        --openrouter) UPFLAGS="$UPFLAGS --openrouter";;
        --model=*) UPFLAGS="$UPFLAGS --model ${a#--model=}";;
        *) echo "usage: bash test-on-a-mac.sh [--broker] [--fresh | --reuse] [--openrouter] [--model=MODEL]" >&2; exit 2;;
    esac
done

die() { echo "mac-vm-test: $*" >&2; exit 1; }
note() { echo "mac-vm-test: $*"; }
[ "$FRESH" = 1 ] && [ "$REUSE" = 1 ] && die "--fresh or --reuse, not both"
if [ "$FRESH" = 0 ] && [ "$REUSE" = 0 ] && command -v limactl >/dev/null 2>&1 \
    && [ -n "$(limactl list --format '{{.Name}}' "$NAME" 2>/dev/null)" ]; then
    die "a VM named $NAME is here from an earlier test, with that test's install (up changes nothing done). Run this again with --fresh to take it away first and test this release, or --reuse to check it as it is."
fi
mkdir -p "$R" || die "can't make $R"
STAMP=$(date +%Y%m%d-%H%M%S)
if [ -n "$(ls -A "$R" 2>/dev/null)" ]; then
    mv "$R" "$T/results-before-$STAMP" && mkdir -p "$R"
fi
S=$R/summary.txt

# the release: this script's own, or one beside it in the test folder
HERE=$(cd "$(dirname "$0")" && pwd -P)
tgz=""
for f in "$T"/trigpoint-*.tar.gz; do [ -f "$f" ] && tgz=$f; done
if [ -x "$HERE/trigpoint-vm" ]; then
    TREE=$(dirname "$HERE")
elif [ -n "$tgz" ]; then
    # a fresh copy of the release from the tarball each time; one from before is moved aside, never deleted
    [ -e "$T/trigpoint" ] && mv "$T/trigpoint" "$T/trigpoint-before-$STAMP"
    { mkdir -p "$T/trigpoint" && tar -xzf "$tgz" -C "$T/trigpoint"; } || die "can't unpack $tgz"
    TREE=$T/trigpoint
elif [ -x "$T/trigpoint/mac/trigpoint-vm" ]; then
    TREE=$T/trigpoint
else
    die "no release here: put trigpoint-*.tar.gz (or a trigpoint/ folder) in $T"
fi
VMCMD=$TREE/mac/trigpoint-vm
[ -x "$VMCMD" ] || chmod +x "$VMCMD"

in_vm() { limactl shell --workdir / "$NAME" -- sudo "$P" "$@"; }
result() {   # PASS|FAIL|INFO NAME TEXT: into the summary and on the screen
    echo "$1 $2: $3" | tee -a "$S"
}
http_code() { curl -s -m "${2:-5}" -o /dev/null -w '%{http_code}' "$1" 2>/dev/null || true; }

cat <<EOF

The Trigpoint Mac VM test. It runs 'mac/trigpoint-vm up' for a VM named $NAME, then checks it, and writes what it
found to $R. Answer its questions as they come (Lima, if it isn't installed; go ahead; your model key, hidden).
The owner key stays in $OWNER, which the results never copy. It makes two small model calls on your key.

EOF

{
    echo "date: $(date -u +%FT%TZ)"
    echo "macOS: $(sw_vers -productVersion 2>/dev/null) ($(uname -m))"
    echo "bash: $BASH_VERSION"
    echo "release: $(git -C "$TREE" rev-parse HEAD 2>/dev/null || echo 'not a git checkout') ($(head -1 "$TREE/SOURCES.txt" 2>/dev/null))"
    echo "brew: $(command -v brew >/dev/null 2>&1 && brew --version 2>/dev/null | head -1 || echo 'not on PATH')"
    echo "lima before: $(limactl --version 2>/dev/null || echo 'not installed')"
    echo "options: ${BROKER:-without the broker}${UPFLAGS}"
} > "$R/00-env.txt"

# --- 0. a fresh VM, if asked ---
if [ "$FRESH" = 1 ] && command -v limactl >/dev/null 2>&1 && [ -n "$(limactl list --format '{{.Name}}' "$NAME" 2>/dev/null)" ]; then
    note "--fresh: the old test VM goes first"
    bash "$VMCMD" --name "$NAME" destroy || die "the old VM is still there"
fi

# --- 1. up, interactive, its screen kept (script(1) keeps what is shown; the hidden key is never shown) ---
note "1. trigpoint-vm up"
# shellcheck disable=SC2086
script -q "$R/01-up-transcript.txt" bash "$VMCMD" --name "$NAME" $BROKER $UPFLAGS up
up_rc=$?
echo "lima after: $(limactl --version 2>/dev/null)" >> "$R/00-env.txt"
if [ $up_rc = 0 ]; then result PASS up "trigpoint-vm up ended well"; else result FAIL up "trigpoint-vm up: exit $up_rc (01-up-transcript.txt)"; fi
limactl list "$NAME" > "$R/01-limactl-list.txt" 2>&1
cp "$HOME/.lima/$NAME/lima.yaml" "$R/01-lima.yaml" 2>/dev/null
for f in "$HOME/.lima/$NAME"/ha.stderr.log "$HOME/.lima/$NAME"/serial*.log; do
    [ -f "$f" ] && tail -200 "$f" > "$R/01-lima-$(basename "$f").txt"
done
if [ $up_rc != 0 ]; then
    in_vm state > "$R/01-vm-state.txt" 2>&1
    limactl shell --workdir / "$NAME" -- sudo tail -150 /var/log/trigpoint-mac/provision.log > "$R/01-provision-log-tail.txt" 2>&1
    note "up didn't finish: what it found is in $R. Stopping here."
    exit 1
fi

# --- 2. on the Mac: one port forwarded, and Lima's own ports on the loopback only ---
note "2. the Mac's side: ports"
# Lima's own: its ssh port, and its host resolver (the DNS server the hostagent runs for the VM, over TCP and UDP, each
# on a free port of the loopback, which its log names: "Start tcp DNS listening on: 127.0.0.1:PORT")
sshport=$(limactl list --format '{{.SSHLocalPort}}' "$NAME")
dnsports=$(grep -oE 'Start (tcp|udp) DNS listening on: (127\.0\.0\.1|\[::1\]):[0-9]+' "$HOME/.lima/$NAME/ha.stderr.log" 2>/dev/null \
    | grep -oE '[0-9]+$' | sort -u | tr '\n' ' ')
{
    echo "## what Lima listens on, on this Mac (TCP)"
    lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR == 1 || /limactl|ssh/'
    echo "## Lima's UDP sockets on this Mac"
    lsof -nP -iUDP 2>/dev/null | awk 'NR == 1 || /limactl/'
    echo "## Lima's ssh port: $sshport"
    echo "## Lima's host resolver (DNS) ports, from its log: ${dnsports:-none found}"
    echo "## the instance's plain mode and mounts, as Lima holds them"
    grep -nE '^(plain|mounts|vmType):|^  (loadDotSSHPubKeys|forwardAgent):|static:|ignore:' "$HOME/.lima/$NAME/lima.yaml"
} > "$R/02-mac-ports.txt" 2>&1
# shellcheck disable=SC2086  # the ports are words
other=$(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | lima_ports_beyond $sshport $dnsports)
if [ -z "$other" ]; then result PASS mac-ports "Lima listens on 781, and on the loopback only for its own ssh ($sshport) and DNS (${dnsports:-none})"
else result FAIL mac-ports "Lima listens on more: $other"; fi
# a UDP socket of Lima's not tied to one peer, on any address but the loopback (its DNS's UDP port is on the loopback)
udp=$(lsof -nP -iUDP 2>/dev/null | awk '/limactl/ && $9 !~ /->/ {print $9}' | grep -vE '^(127\.0\.0\.1|\[::1\]):[0-9]+$' | sort -u | tr '\n' ' ')
if [ -n "$udp" ]; then result INFO mac-udp "Lima holds UDP sockets beyond the loopback: $udp(02-mac-ports.txt)"; fi
c=$(http_code http://localhost:781/)
if [ "$c" != 000 ]; then result PASS page-local "http://localhost:781/ answers on this Mac (HTTP $c)"; else result FAIL page-local "nothing answers at http://localhost:781/"; fi
ip=$(ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null)
if [ -n "$ip" ]; then
    c=$(http_code "http://$ip:781/" 5)
    if [ "$c" = 000 ]; then result PASS page-lan "the page doesn't answer on this Mac's network address"
    else result FAIL page-lan "the page answers on this Mac's network address (HTTP $c)"; fi
else
    result INFO page-lan "no network address on en0 or en1 to try"
fi
# a listener in the VM, as root, on two ports: neither may reach the Mac (no automatic forwarding)
limactl shell --workdir / "$NAME" -- sudo sh -c 'cd /tmp && (nohup python3 -m http.server --bind 127.0.0.1 20051 >/dev/null 2>&1 &) && (nohup python3 -m http.server --bind 0.0.0.0 20052 >/dev/null 2>&1 &)'
sleep 8
c1=$(http_code http://127.0.0.1:20051/ 3); c2=$(http_code http://127.0.0.1:20052/ 3)
if [ "$c1" = 000 ] && [ "$c2" = 000 ]; then result PASS no-other-forward "ports opened in the VM (20051, 20052) don't reach this Mac"
else result FAIL no-other-forward "a port opened in the VM reached this Mac (20051: $c1, 20052: $c2)"; fi
limactl shell --workdir / "$NAME" -- sudo pkill -f 'http.server --bind (127.0.0.1 20051|0.0.0.0 20052)'

# --- 3. in the VM: its checks, with the README's model calls ---
note "3. the VM's checks (two small model calls on your key)"
in_vm checks --spend --mac-home "$HOME" < /dev/null > "$R/03-vm-checks.txt" 2>&1
grep -E '^(PASS|FAIL|INFO) ' "$R/03-vm-checks.txt" | sed 's/^\([A-Z]*\) /\1 vm:/' >> "$S"
grep -E '^(PASS|FAIL) ' "$R/03-vm-checks.txt"

# --- 4. the agent's shell, as trigpoint-vm shell opens it (the lines run there, so they are quoted here) ---
note "4. the agent's shell"
# shellcheck disable=SC2016
printf '%s\n' 'echo "user: $(id -un) groups: $(id -nG)"' 'sudo -n true 2>/dev/null; echo "sudo: exit $?"' \
    'echo "base url: ${ANTHROPIC_BASE_URL%%/a/*}"' 'echo "max output: ${CLAUDE_CODE_MAX_OUTPUT_TOKENS:-unset}"' 'claude --version' \
    'curl -s -m 5 -o /dev/null -w "example.com: %{http_code}\n" https://example.com' 'exit' \
    | limactl shell --workdir / "$NAME" -- sudo "$P" agent-shell > "$R/04-agent-shell.txt" 2>&1
a=$R/04-agent-shell.txt
if grep -q '^user: agent groups: agent$' "$a" && grep -q '^sudo: exit 1$' "$a" && grep -q '^base url: http://127.0.0.1:784$' "$a" \
    && grep -q 'max output: 8000$' "$a" && grep -q '^example.com: 000$' "$a"; then
    result PASS agent-shell "the shell is the agent's: no sudo, its model at the door (output 8000), no host off the allowlist"
else
    result FAIL agent-shell "the agent's shell isn't as it should be (04-agent-shell.txt)"
fi

# --- 5. a pause, and its lift signed with the owner key on this Mac (the door's README, Check it's working) ---
note "5. a pause, and a lift signed on this Mac"
{
    echo "## pause, and the lift's decision (in the VM)"
    in_vm test check_5 < /dev/null
    limactl shell --workdir / "$NAME" -- sudo cat /root/lift.decision.json > "$OWNER/my-agent/lift.decision.json"
    echo "## signed on this Mac with the owner key"
    py=""
    for c in python3.14 python3.13 python3.12 python3.11 python3 /opt/homebrew/bin/python3 /usr/local/bin/python3; do
        p=$(command -v "$c" 2>/dev/null) || continue
        "$p" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null && { py=$p; break; }
    done
    shim=$(mktemp -d "${TMPDIR:-/tmp}/mac-vm-test.XXXXXX"); ln -s "$py" "$shim/python3"
    ( cd "$OWNER/my-agent" && PATH="$shim:$PATH" TP_TREE="$TREE" bash -c ". '$TREE/mac/owner-steps.sh'; blk_check_6" ) && echo "signed: lift.approval.json"
    rm -f "$shim/python3"; rmdir "$shim"
    limactl shell --workdir / "$NAME" -- sudo sh -c 'umask 077; cat > /root/lift.approval.json' < "$OWNER/my-agent/lift.approval.json"
    echo "## recorded (in the VM)"
    in_vm test check_7 < /dev/null
    echo "## the record checked, the daemon stopped then started (in the VM)"
    in_vm test check_8 < /dev/null
} > "$R/05-pause-lift.txt" 2>&1
if grep -q 'recorded: daemon row' "$R/05-pause-lift.txt" && grep -q 'result: consistent-unwitnessed' "$R/05-pause-lift.txt" \
    && grep -qE 'daemon row [0-9]+: checks out' "$R/05-pause-lift.txt"; then
    result PASS pause-lift "paused, lifted with the owner key's signature made on this Mac, the record checks"
else
    result FAIL pause-lift "the pause and signed lift (05-pause-lift.txt)"
fi

# --- 5b. a host signed onto the allowlist with the owner key on this Mac (the door's README, Check it's working) ---
note "5b. a host signed onto the allowlist on this Mac"
{
    echo "## proposed, and its decision (in the VM)"
    in_vm test check_7a < /dev/null
    limactl shell --workdir / "$NAME" -- sudo cat /root/allowlist.decision.json > "$OWNER/my-agent/allowlist.decision.json"
    echo "## signed on this Mac with the owner key"
    ( cd "$OWNER/my-agent" && TP_TREE="$TREE" bash -c ". '$TREE/mac/owner-steps.sh'; blk_check_7b" )
    limactl shell --workdir / "$NAME" -- sudo sh -c 'umask 077; cat > /root/allowlist.approval.json' < "$OWNER/my-agent/allowlist.approval.json"
    echo "## recorded, and the host reached through the proxy (in the VM)"
    in_vm test check_7c < /dev/null
} > "$R/05b-allowlist.txt" 2>&1
if grep -q 'recorded: lock row' "$R/05b-allowlist.txt" && grep -qx '200' "$R/05b-allowlist.txt"; then
    result PASS allowlist-signed "a host signed with the owner key on this Mac, recorded, and reached through the proxy"
else
    result FAIL allowlist-signed "the host signed onto the allowlist (05b-allowlist.txt)"
fi

# --- 6. the page link, as trigpoint-vm page gives it (it opens your browser; the link is kept out of the results) ---
note "6. trigpoint-vm page (your browser opens the local page)"
bash "$VMCMD" --name "$NAME" page 2>&1 | sed -E 's/(open\?t=)[A-Za-z0-9_.~%-]+/\1(one-use token, left out)/' > "$R/06-page.txt"
if grep -q 'http://localhost:781/open?t=(one-use token' "$R/06-page.txt"; then result PASS page "a one-use link to http://localhost:781 was printed and opened"
else result FAIL page "no page link (06-page.txt)"; fi

# --- 7. the dry run, and the status ---
# shellcheck disable=SC2086
bash "$VMCMD" --name "$NAME" $BROKER $UPFLAGS --dry-run up > "$R/07-dry-run.txt" 2>&1
bash "$VMCMD" --name "$NAME" status > "$R/07-status.txt" 2>&1

# --- 8. the model key in nothing written on this Mac: every result file, and Lima's own files, looked through in
# the VM, where the key is (the key itself is never brought out) ---
note "8. looking for the model key in what this test and Lima wrote"
for f in "$R"/* "$HOME/.lima/$NAME"/*.log "$HOME/.lima/$NAME/lima.yaml"; do
    [ -f "$f" ] && cat "$f"
done | in_vm leak-scan > "$R/08-leak-scan.txt" 2>&1
if grep -q 'no piece of the model key' "$R/08-leak-scan.txt"; then result PASS no-key-leak "$(cat "$R/08-leak-scan.txt")"
else result FAIL no-key-leak "$(cat "$R/08-leak-scan.txt")"; fi

# --- the summary ---
counts="passed: $(grep -c '^PASS' "$S"), failed: $(grep -c '^FAIL' "$S"), notes: $(grep -c '^INFO' "$S")"
printf '\n%s\n' "$counts" >> "$S"
cat > "$R/README.txt" <<'EOF'
What each file shows:
  summary.txt          every check, one line each: PASS, FAIL or INFO, and the counts
  00-env.txt           macOS, bash, Homebrew and Lima versions, the release's commits, the options
  01-up-transcript.txt what trigpoint-vm up showed (the hidden key prompt shows nothing typed)
  01-limactl-list.txt, 01-lima.yaml, 01-lima-*.txt   the VM as Lima holds it, and the tail of Lima's own logs
  02-mac-ports.txt     what Lima listens on, on the Mac (its own ssh and DNS ports named), and the instance's plain
                       mode, mounts and port rules
  03-vm-checks.txt     the VM's checks: no Mac folder, the agent's user (no sudo, no key), the wall, the units, the
                       door's log, two model calls through the door
  04-agent-shell.txt   trigpoint-vm shell, driven: who it is, sudo refused, the door's address, the wall
  05-pause-lift.txt    the door README's pause and signed lift: signed with the owner key on the Mac, recorded, the
                       record checked
  05b-allowlist.txt    the door README's host signed onto the allowlist on the Mac, recorded, and reached through
                       the proxy as the agent's user
  06-page.txt          trigpoint-vm page, its one-use token left out
  07-dry-run.txt, 07-status.txt   every Mac command up would run, and the VM's units now
  08-leak-scan.txt     whether any piece of the model key is in the files above or Lima's logs
EOF
echo
cat "$S"
echo
note "results: $R. The VM stays: bash $VMCMD --name $NAME destroy takes it away (the owner folder stays)."
grep -q '^FAIL' "$S" && exit 1
exit 0
