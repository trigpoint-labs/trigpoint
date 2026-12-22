# Deploying the broker on the agent's box

**PREVIEW: run it on a test box first.** The broker is a preview in this release. These steps and checks ran end to end
on a test box (a fresh Ubuntu 24.04 LXD container on the test rig, 10 and 11 Dec 2026), before the allowlist's steps
(step 0's 4c, the egress proxy's unit in step 11) were added, and not yet on an owner's own box. These steps, the
allowlist's with them, ran on a second box on 21 Dec 2026 (a fresh Ubuntu 24.04 LXD container, systemd 255 without
`+BPF_FRAMEWORK`), as the candidate stood that day, before two later fixes (this unit's one `SocketBindAllow=` line a
port, and the egress proxy's drain when it stops): steps 1 to 13, step 10 with the agent's pass but no real logins; step
14, the leak checks, which need real logins or a reboot, wasn't run. No box with systemd built `+BPF_FRAMEWORK` has run
them. The broker's wall and its harnesses are checked here, on the box, not on the bench. Written for Ubuntu 24.04
(systemd 255), run top to bottom as root, with the daemon's DEPLOY.md beside it: that one has the daemon's unit, the
agent's side (its unit, the door to its model, Claude Code's managed settings) and the standby. One box runs one agent
(v0).

The ports, every one under 1024 so the agent's user can't take one while its service is down (check
`sysctl net.ipv4.ip_unprivileged_port_start` says 1024, and `ss -ltn` that none is taken: 783 is IANA's for
SpamAssassin's `spamd`):

| Port | What | Who may reach it |
|---|---|---|
| 781 | the daemon's local page | the owner's browser (root, the standby); never the agent |
| 782 | the daemon's agent port | the agent, the broker |
| 783 | the broker | the agent |
| 784 | the door (the agent's model) | the agent |
| 785 | the egress proxy (squid) | the broker (its forwarders) |
| 786 | the broker's GitHub forwarder (adds GitHub's login) | GitHub's server's user; the agent only to be refused and recorded |
| 787 | the broker's Slack forwarder (adds Slack's login) | Slack's server's user; the agent only to be refused and recorded |
| 788 | the allowlist's egress proxy (`trigpoint-egress`: the hosts the owner signed, DAEMON_SPEC D24) | the agent |

A port changed is changed everywhere it appears: the configs, the units, `/etc/trigpoint/wall.nft`, the harness cards
and the checks.

## Install, in order

One sequence for the whole box, both DEPLOYs together: follow it top to bottom, as root; each step points to the
section (here, or "D:" for the daemon's DEPLOY.md) that has its lines and says why. Every command is run by its full
path under `/opt` (nothing puts them on PATH). Ubuntu 24.04, systemd 255 or later.

0. The door's README install, steps 1 to 4 (`door/README.md`): packages, the users `trigpoint`, `door`, `agent` and
   `trigpoint-egress`, the release cloned to `/opt/trigpoint` with its `/opt/trigpoint-daemon`, `/opt/trigpoint-disc`
   and `/opt/trigpoint-door/src` links, the place and its log key, the daemon behind the door's wall, the door, and the
   allowlist's egress proxy (step 4c). The steps below take that box over; they don't make those again.
1. Users, folders, cron and at (Users, below): the door's users aligned, the broker's made.
2. The broker's link and GitHub's server, root's, under `/opt`; the broker's config (What root installs).
3. Core files: apport off, systemd-coredump keeping nothing (Core files).
4. The wall: its file, its unit and its timer, enabled and started (The wall). Nothing else here starts without it.
   Then the walled units' AppArmor profile, loaded, and what of the units' lines systemd and the kernel here enforce
   (The wall: the socket tables, and what is in force here). Then the door's wall handed over to it (The wall:
   handing over from the door's wall).
5. The egress proxy: squid installed without starting, its config, then started (The egress proxy).
6. The place's tool list: the place the door's README made has none; add it as a signed limits change (The place's
   tool list, below).
7. The daemon's unit: installed, enabled, started; then, yourself in a terminal (never in a script whose output is
   kept), `trigpoint-daemon open` gives the page's one-use link (D: The daemon's unit).
8. The token copies the daemon made at its first start: the broker's `broker.token` and `answer.pub` (What root
   installs), the agent's `tools.token` and `agent.token`, the runner's `runner.token` (D: The agent's side, The
   runner). The door's `door.token` is copied at step 11, once `/etc/trigpoint-door` is there.
9. The broker's unit: installed, enabled, started (The broker's unit; Starting).
10. The logins, the pins and the agent's pass, as the broker's user (The store, the pin and the pass).
11. The door: its README made it at step 0, with the model's key, the agent's pass, door.env and its config. Leave
    those as they are, and don't write the key file again. What is left: its source checked against its pin and its
    launcher put in place, then `door.token` copied, door.env made root's 0600 (as the README wrote it), and the
    door's unit for this box (the broker's wall) installed and started (D: The door). Then the egress proxy's unit
    for this box, behind the broker's wall (D: The allowlist's egress proxy).
12. Claude Code, root's; its managed MCP file, then its managed settings (D: Claude Code's settings).
13. The agent's unit: installed, never enabled (D: The agent's unit). The owner's runner starts it for each run.
14. The checks (Leak checks, below), and every Trigpoint unit's drop-ins: only the files these steps
    wrote (Starting, the order, and upgrades: the drop-in lines), the others moved aside.

## Users

Every user the box needs, each in a group of its own and no other. The door's README made
`trigpoint`, `door` and `agent` already (with `/nonexistent` homes, and the agent with `/bin/bash`): each is made here
only if it is missing, and aligned with `usermod` either way. The agent's shell stays `/bin/bash`, as the door's
README sets it: the runs on the test boxes had it, and Claude Code's Bash tool ran under it there. What keeps the
agent's user from logging in is not its shell: it has no password (`passwd -S agent` says `L`, locked, as `useradd`
leaves it) and no ssh key (no `/home/agent/.ssh/authorized_keys`), so no one but root can become it (by sshd or `su`);
and the wall lets its user reach only 782, 783 and 784 here, and the egress proxy on 788 (786 and 787 only to be
refused), so a shell it runs reaches off the box only the hosts the owner signed onto the allowlist, through the
proxy; a connection that goes around the proxy is dropped (The wall).

    # usermod won't move a home while the user runs a process: the door's daemon and door stop here, and start again at
    # steps 4 (the daemon, behind the broker's wall) and 11 (the door)
    systemctl stop agent trigpoint-door trigpoint-daemon 2>/dev/null
    u() {   # USER HOME SHELL [useradd's other options]: made if missing, its home and shell set either way
      n=$1 h=$2 s=$3; shift 3
      id -u "$n" >/dev/null 2>&1 || useradd --home-dir "$h" --shell "$s" --user-group "$@" "$n"
      usermod -d "$h" -s "$s" "$n"
    }
    u trigpoint /srv/trigpoint-daemon /usr/sbin/nologin --system                       # the daemon
    u agent /home/agent /bin/bash --create-home                                         # the agent: the door's shell
    install -d -m 0755 -o agent -g agent /home/agent                                    # its own, made if it wasn't
    u door /var/lib/trigpoint-door /usr/sbin/nologin --system                           # the door
    useradd --system --home-dir /srv/trigpoint-tools --shell /usr/sbin/nologin --user-group trigpoint-tools
    for s in github slack; do
      useradd --system --no-create-home --home-dir /var/lib/trigpoint-tools-$s --shell /usr/sbin/nologin \
          --user-group trigpoint-tools-$s
      install -d -m 0700 -o trigpoint-tools-$s -g trigpoint-tools-$s /var/lib/trigpoint-tools-$s
    done
    # the daemon's root, /srv/trigpoint-daemon: a folder of its own that nothing else on a Trigpoint box uses
    # (another stack can keep /srv/trigpoint for its own units, which may make it root's 0700 at every start).
    # It is root's (every folder above the daemon's state and place is: D); the two inside are its user's. One block:
    # if the folder is there and isn't the daemon's (root's, holding only state, place and log.key, each the daemon's
    # user's), it stops before anything is changed
    (
      r=/srv/trigpoint-daemon
      if [ -e $r ] || [ -L $r ]; then
        ok=yes
        [ ! -L $r ] && [ "$(stat -c %U:%G $r)" = root:root ] \
          && [ -z "$(ls -A $r | grep -vxE 'state|place|log\.key')" ] || ok=
        for f in state place log.key; do [ ! -e $r/$f ] || [ "$(stat -c %U $r/$f)" = trigpoint ] || ok=; done
        # the STOP line first, then out of the block
        [ -n "$ok" ] || { echo "STOP: $r is there and isn't the daemon's: nothing changed"; exit 1; }
      fi
      install -d -m 0755 -o root -g root $r
      install -d -m 0700 -o trigpoint -g trigpoint $r/state $r/place
    ) || echo "the block above stopped: read its line, and go no further until it is put right"
    install -d -m 0700 -o trigpoint-tools -g trigpoint-tools /srv/trigpoint-tools /srv/trigpoint-tools/state \
        /srv/trigpoint-tools/store
    getent group agent trigpoint trigpoint-tools    # each lists no member: no one else is in the agent's group
    passwd -S agent | awk '{print $2}'               # L: no password to log in with
    ls -a /home/agent/.ssh 2>/dev/null                # nothing, or no authorized_keys: no key to log in with
    # the agent's home is its own (Claude Code writes ~/.claude), its dotfiles from /etc/skel root's (D). Once, here,
    # before the agent's first run: -h changes a link itself, never what it points at
    find /home/agent -maxdepth 1 -name '.*' -type f -exec chown -h root:root {} +

The proxy runs as Ubuntu's own `proxy` user (squid's). The agent's user is in no group that can read the daemon's or
the broker's state; the broker's user in none that can read the daemon's. Each server's user can read its program and
the broker's checkout (root's, 0755) and nothing of the broker's: its state stays 0700 to `trigpoint-tools`. The
broker starts each server as its user, with only its own login in its environment (so in its `/proc/PID/environ`,
which that user and root can read, and no other server and not the broker).

The broker runs a server only as a user made for it, as above: never root or a user in root's group, never its own
user, never one these steps name for another role (`root`, `agent`, `trigpoint`, `standby`, `trigpoint-tools`, and
`nobody`), never one with a login shell (only `/usr/sbin/nologin`, `/sbin/nologin` or `false`), never one whose home
isn't the folder its config names (`home`, required with `user`: a folder that user owns and no one else can read,
enter or write in, as `install -d -m 0700` above makes it), and never one in any group but its own or whose group another user
shares. It refuses to start the server otherwise, and says which; and `serve` and `pin` refuse to start at all while
a configured server's user is one of those.

The agent's user can't leave its unit by the system's schedulers or a session of its own:

    # cron and at read these when no .allow file exists; each line once, however often this is run
    grep -qx agent /etc/cron.deny 2>/dev/null || echo agent >> /etc/cron.deny
    grep -qx agent /etc/at.deny 2>/dev/null || echo agent >> /etc/at.deny
    # a crontab or an at job the agent's user has already left still runs: none is left
    crontab -r -u agent 2>/dev/null || true
    command -v atq >/dev/null && for j in $(atq | awk '$NF == "agent" {print $1}'); do atrm "$j"; done
    loginctl disable-linger agent                                # no user manager of its own between logins

## What root installs

Everything the broker runs is root's, and no folder above it is writable by another user:

    install -d -m 0755 -o root -g root /opt /etc/trigpoint /etc/trigpoint-broker /etc/trigpoint/agent
    # the release, cloned to /opt/trigpoint by the door's README (step 1), which made /opt/trigpoint-daemon and
    # /opt/trigpoint-disc links into it: the broker's link the same way, all of it root's and read-only to the rest
    ln -sfn /opt/trigpoint/broker /opt/trigpoint-broker
    chown -R root:root /opt/trigpoint; chmod -R go-w /opt/trigpoint
    ls -ld /opt/trigpoint-broker/ /opt/trigpoint-daemon/ /opt/trigpoint-disc/      # each a link to a folder of the release
    # (a broker checked out on its own instead, beside its own daemon and disc: cp -aT ./trigpoint-broker
    # /opt/trigpoint-broker, and the same for each, -T so the checkout becomes the folder)

- the broker at `/opt/trigpoint-broker`, the daemon at `/opt/trigpoint-daemon` (the broker uses its envelope and
  signature code), the disc at `/opt/trigpoint-disc` (the daemon's library, `TRIGPOINT_DISC`): links into the release
  at `/opt/trigpoint`;
- GitHub's own MCP server at `/opt/github-mcp-server/github-mcp-server` (root, 0755): from its release page, checked
  against the release's published checksum, or built from its source at the commit `pins/github-mcp-server.json`
  names, with the build line there (Go fetches the toolchain the module asks for), and checked against the sha256 it
  records (two builds from empty caches gave the same program). Never `npx`, `docker run`, a name looked up on PATH,
  or a package that only borrows the name;
- the config, `/etc/trigpoint-broker/broker.json`, root:trigpoint-tools 0640:

      {"address": "127.0.0.1:783",
       "state": "/srv/trigpoint-tools/state", "store": "/srv/trigpoint-tools/store",
       "daemon": {"port": 782, "token_file": "/srv/trigpoint-tools/broker.token",
                  "answer_pub": "/srv/trigpoint-tools/answer.pub"},
       "upstreams": {"github": {"command": "/opt/github-mcp-server/github-mcp-server", "args": ["stdio"],
                                "login": "github", "token_env": "GITHUB_PERSONAL_ACCESS_TOKEN",
                                "account": "LOGINS-OWN-USER-NAME",
                                "user": "trigpoint-tools-github", "home": "/var/lib/trigpoint-tools-github",
                                "map": "/opt/trigpoint-broker/maps/github.json",
                                "forward": {"service": "github", "port": 786, "mark": 1926}},
                     "slack": {"command": "/usr/bin/python3",
                               "args": ["-I", "/opt/trigpoint-broker/trigpoint_broker/connectors/slack_mcp.py"],
                               "pin_files": ["/opt/trigpoint-broker/trigpoint_broker/connectors/slack_mcp.py"],
                               "login": "slack", "token_env": "SLACK_BOT_TOKEN",
                               "user": "trigpoint-tools-slack", "home": "/var/lib/trigpoint-tools-slack",
                               "map": "/opt/trigpoint-broker/maps/slack.json",
                               "forward": {"service": "slack", "port": 787, "mark": 1927}}},
       "egress_proxy": "127.0.0.1:785"}

  Write it as root (`install -m 0640 -o root -g trigpoint-tools /dev/null /etc/trigpoint-broker/broker.json`, then
  edit). Edit it with an editor that keeps the file's owner, group and mode, and check after each edit:
  `stat -c '%U:%G %a' /etc/trigpoint-broker/broker.json` says `root:trigpoint-tools 640` (`sed -i` makes a new file:
  root's group, and the broker's user can no longer read it).

  `address` is the broker's port (783, above): only a process with `CAP_NET_BIND_SERVICE` can take it (the unit gives
  the broker that capability). `user` is the server's own user (above), `home` its own folder, its home in the user
  database; the broker refuses a user that isn't one made for the server (above), or one user for two servers.

  `forward` points the server at the broker's forwarder on that port: the server is given a
  stand-in of its login's shape and `GITHUB_HOST=http://127.0.0.1:786` (or `SLACK_API_BASE=http://127.0.0.1:787/api`),
  never the login; the forwarder, in the broker, as its user, adds the login on the way out and reaches the service
  through `egress_proxy`. It serves only the server's own user, known before a byte is read by the mark the wall sets
  on that user's connections to its port (`mark`: 0x786 is 1926, 0x787 is 1927; the wall's rows below, and
  `net.ipv4.tcp_fwmark_accept = 1`, Core files), and sends each
  path to the service's own fixed hosts, and adds the login only while the server's pin matches (README, "Logins out
  of the servers"). A server with `forward` may not set `GITHUB_HOST`, `SLACK_API_BASE` or a proxy in its `env`.

  `account` (optional) is the GitHub user name the login belongs to: a fork or a new repo with no organization is
  made there, and is judged there; without it such a call is refused. The broker takes it as written, so give the
  login's own name and no other.

  GitHub's login is a fine-grained personal access token (`github_pat_...`), never a classic one (`ghp_...`). GitHub's
  server at the pinned commit (`internal/ghmcp/server.go`, `RunStdioServer`) asks GitHub for a classic token's scopes
  at every start and hides the tools they don't allow, and when that ask fails (the network not up yet, the proxy
  down) it serves every tool: with a classic token its tool list, and so whether the owner's pin matches, depends on
  the network at that start. For any other token it asks nothing, and the list is its toolsets'. `pin`
  says so when the login it is given is a classic one.

  Or a GitHub App (needs `forward`): the broker mints the App's installation tokens, an hour
  each, and the forwarder adds them; the server never holds the App's key or a token. Add it as one line, the key
  read from its file by `base64`, never on a command line:
  `{ printf 'ghapp:APP_ID:INSTALLATION_ID:'; base64 -w0 APP-KEY.pem; } | sudo -u trigpoint-tools
  /opt/trigpoint-broker/bin/trigpoint-broker login add github --config /etc/trigpoint-broker/broker.json`, then
  remove the key file. The App's permissions are the login's scope; `openssl` signs the request for each token.

  Slack's login is a bot token (`xoxb-...`) of an app the owner makes in the workspace, with only the scopes its tools
  use: `channels:read` (and `groups:read` for private channels), `channels:history` (`groups:history`), `users:read`,
  `reactions:write`, `chat:write`. Its pin holds the hash of the Python program file the config names
  (`/usr/bin/python3`, as the link resolves: `/usr/bin/python3.12`) and of the connector's file: not Python's standard
  library, not the shared libraries it loads. So a Python update (unattended-upgrades applies them) changes the pinned
  file: at Slack's next start its pin doesn't match, every Slack call is refused, and the broker says so in its journal
  (`journalctl -u trigpoint-broker`: "slack's pin doesn't match ... /opt/trigpoint-broker/bin/trigpoint-broker pin slack") as well as in
  `status`, until the owner reads what changed and pins it again. Install the apt hook that says so as soon
  as apt has changed it, rather than at Slack's next start:

      install -m 0644 /opt/trigpoint-broker/deploy/80trigpoint-python /etc/apt/apt.conf.d/80trigpoint-python
      apt-config dump >/dev/null && echo "apt reads it"    # a hook apt can't read stops every apt command

  The hook runs the broker's `deploy/trigpoint-python-note`, which says so in the journal, changes nothing else and
  never fails apt (the hook's own line holds no quoting apt can misread). It changes nothing; holding Python back
  instead (`apt-mark hold`) would hold back its security updates. A copy of the interpreter under `/opt` would keep the
  pin matching while the standard library under it changed, so the pin would cover less while looking the same: not
  done.

- the broker's own copy of the daemon's `broker.token` (the broker's alone: never the agent's `tools.token`) and of
  `answer.pub`, made by root after the daemon's first start (step 8 of Install, in order: the daemon makes them):

      install -m 0400 -o trigpoint-tools /srv/trigpoint-daemon/state/broker.token /srv/trigpoint-tools/broker.token
      install -m 0444 -o root /srv/trigpoint-daemon/state/answer.pub /srv/trigpoint-tools/answer.pub

## The place's tool list

The place the door's README made (its step 2) has limits with no `tools` cap, so every tool call is refused as off
the list. Add the tool list as a signed limits change, which keeps the record the place already holds: on the
local page (`trigpoint-daemon open --state /srv/trigpoint-daemon/state`, as the daemon's user, gives the link), set up
signing if it isn't (the page makes a passkey and the owner key adds it: the daemon's README, Approvals), then
Limits, "Every limit … (edit as JSON)": add the `tools` block (the daemon's README, Tools, asks and the standby, has its
form; the servers are `github` and `slack`, the tools named as each server's map names them), and sign it. The page
shows every number and entry the change makes before it asks for the signature.

Making the place again instead (the door's README step 2, with `"tools": {...}` in `caps.json`, then its step 3's
copy) starts a new record and loses the one there: only on a box with nothing worth keeping, with the daemon stopped:

    systemctl stop agent trigpoint-door trigpoint-daemon
    mv -T /srv/trigpoint-daemon/place /srv/trigpoint-daemon/place.old-$(date +%Y%m%d%H%M%S)
    # then the door's README step 3's lines for the place and log.key, and: systemctl start trigpoint-daemon trigpoint-door

## Core files

The daemon's memory holds its log key, `answer.key` and `broker.token`; the broker's holds every login. Neither ever
leaves a core file: each unit has `LimitCORE=0`, and each process, as `serve` starts, marks itself not
dumpable (`PR_SET_DUMPABLE` 0), so the kernel writes no core for it whatever `core_pattern` says, and no other
process of its user can read its memory. A server the broker starts is a new program, dumpable again: Ubuntu pipes
cores to apport, which may write a `.crash` file for a packaged program whatever `LimitCORE` says. So on the box:

    systemctl disable --now apport.service; sed -i 's/^enabled=1/enabled=0/' /etc/default/apport
    # if systemd-coredump is installed (core_pattern names it): keep nothing
    install -d /etc/systemd/coredump.conf.d
    printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' > /etc/systemd/coredump.conf.d/trigpoint.conf
    sysctl -w fs.suid_dumpable=0; echo 'fs.suid_dumpable = 0' > /etc/sysctl.d/60-trigpoint.conf
    # the broker's forwarders know a server's connection by the wall's mark on it: the kernel
    # gives an accepted connection its SYN's mark only with this on; off, every caller is refused
    sysctl -w net.ipv4.tcp_fwmark_accept=1; echo 'net.ipv4.tcp_fwmark_accept = 1' >> /etc/sysctl.d/60-trigpoint.conf

Check: `cat /proc/sys/kernel/core_pattern` (a `|` program is apport or systemd-coredump, now off or keeping nothing).

## The wall

The agent's user reaches only the daemon's agent port, the broker, the door and the allowlist's egress proxy (788,
its packets marked; and the broker's forwarders, which refuse it and record the attempt); the
allowlist's proxy's user only the resolver's stub, the daemon's agent port and public addresses over TCP (which of them
is the signed allowlist's, DAEMON_SPEC D24); the broker's user only the daemon's agent port and the broker's egress
proxy, squid (its forwarders); each server's user only its own forwarder; the proxy's user only port 443 outside this
machine's own networks, and the resolver's stub for the services' names. nftables can't match a host name, so the proxy is what
names the hosts (below). The table is a file of its own, loaded by a unit of its own at boot, before the network and
before anything walled:

    install -m 0644 /opt/trigpoint-broker/deploy/wall.nft /etc/trigpoint/wall.nft
    for u in trigpoint-wall.service trigpoint-wall-check.service trigpoint-wall-check.timer; do
      install -m 0644 /opt/trigpoint-broker/deploy/$u /etc/systemd/system/$u
    done
    systemctl daemon-reload
    systemctl enable trigpoint-wall.service; systemctl enable --now trigpoint-wall-check.timer
    systemctl restart trigpoint-wall.service       # restart: a wall already running loads the new file
    nft list table inet trigpoint                  # the table, as the file has it

`/etc/trigpoint/wall.nft` (the broker's `deploy/wall.nft`) holds every user's rows, the agent's included: it replaces
the example in the daemon's DEPLOY.md. Never enable Ubuntu's stock `nftables.service` to load it: its
`/etc/nftables.conf` begins with `flush ruleset`, which wipes every other table on the machine (ufw's, docker's).
`trigpoint-wall.service` touches only the table `inet trigpoint`.

Another ruleset loader already on the box flushes the wall with everything else if it runs after it (on
the first rig, Ubuntu's `nftables.service` was enabled, and ran at boot 1.4 s before the wall with nothing ordering the
two). The wall's unit orders itself after `nftables.service`, `ufw.service` and `netfilter-persistent.service`, so at
boot it loads after them. Check, before the wall's step:

    systemctl is-enabled nftables.service ufw.service netfilter-persistent.service 2>/dev/null
    grep -n 'flush ruleset' /etc/nftables.conf /etc/nftables/*.nft 2>/dev/null

- `nftables.service` enabled and its config flushes the ruleset: disable it (`systemctl disable --now nftables`)
  unless the box needs its rules. If it does, take `flush ruleset` out of `/etc/nftables.conf` and have it delete
  and define only its own tables (as `wall.nft` does), so a `systemctl restart nftables` later can't flush the wall.
  Kept as it is, only the boot is in order (the ordering): a later restart of it flushes the wall, and every walled unit
  is unwalled until the timer's check reloads the table (within a minute).
- ufw (iptables-nft) flushes only its own chains: it leaves `inet trigpoint` alone, and the ordering is enough.

**Handing over from the door's wall.** The door's README walled the agent with its own table (`inet
trigpoint_door_wall`, from `trigpoint-door-wall.service`), which lets the agent reach 782 and 784 only. With both
loaded, the agent can't reach the broker (783) or its forwarders (786, 787). Once the broker's wall is loaded (above),
take the door's out and put the daemon's own units (which require the broker's wall) in place of the door's copies:

    nft list table inet trigpoint >/dev/null && echo "the broker's wall is loaded"     # first: never unwalled between
    systemctl stop agent 2>/dev/null
    install -m 0644 /opt/trigpoint-daemon/deploy/trigpoint-daemon.service /etc/systemd/system/trigpoint-daemon.service
    systemctl disable --now trigpoint-door-wall          # its stop deletes inet trigpoint_door_wall
    nft delete table inet trigpoint_door_wall 2>/dev/null; rm -f /etc/systemd/system/trigpoint-door-wall.service
    systemctl daemon-reload; systemctl restart trigpoint-daemon
    # the door's unit is the daemon's too, at step 11 (D: The door), with its launcher

Check:

    nft list tables | grep -c trigpoint_door_wall        # 0
    systemctl is-active trigpoint-daemon                  # active, behind the broker's wall
    runuser -u agent -- curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:782/   # an answer (not 000)
    runuser -u agent -- curl -s -m 3 -o /dev/null -w '%{http_code}\n' http://127.0.0.1:781/   # 000: refused

**The socket tables, and what is in force here**. The broker's and the agent's units run under the
AppArmor profile `trigpoint-walled` (`AppArmorProfile=` in both), which allows what the units allow and denies what
would let one signal the other through the machine: reading `/proc/PID/net` (the box's socket tables), a file lock
outside what each writes of its own, the network devices' counters in `/sys`, and tracing another process (What the
units can't hide from each other, below). Load it
before the broker's unit or the agent's first starts: where AppArmor is on, a unit naming a profile that isn't loaded
doesn't start.

    install -m 0644 /opt/trigpoint-broker/deploy/trigpoint-walled.apparmor /etc/apparmor.d/trigpoint-walled
    aa-enabled && apparmor_parser -r -W /etc/apparmor.d/trigpoint-walled
    aa-status | grep -x '   trigpoint-walled'             # loaded, in the enforce list
    grep -x 'trigpoint-walled (enforce)' /sys/kernel/security/apparmor/profiles
    systemctl --version | grep -o '[+-]BPF_FRAMEWORK'    # + : SocketBindDeny/Allow are in force here; - : they aren't
    systemctl restart trigpoint-wall; journalctl -b -t trigpoint-wall-check | tail -3   # what its start says

The wall's start (`trigpoint-wall-check systemd`) says plainly in the journal what of the units' lines isn't in force
on this machine, and keeps it for `trigpoint-broker status`; every later check (the timer's, each minute, and each
walled unit's start) looks again and keeps what it finds, saying a change once. The wall's unit and both walled units
start after `apparmor.service` (`After=`, `Wants=`), so at boot the profile is loaded before they look or run (on the
rig the wall's check ran 0.3 s before AppArmor had loaded its profiles, and status said the profile wasn't loaded until
it was looked at again). Only a profile loaded to enforce, by a systemd built `+APPARMOR`, is said to be in force; a
state that can't be told (not root) is said so, never "in force":

- systemd built `-BPF_FRAMEWORK` (Ubuntu 24.04's own, and the box team's): the units' `SocketBindDeny=` and
  `SocketBindAllow=` are read and do nothing, so a server taken over and the agent can each listen on a loopback port
  of their choosing (the wall still refuses every packet between them). Where systemd is built `+BPF_FRAMEWORK`, they
  are meant to let the units bind nothing but the broker's 783 and its forwarders' 786 and 787 (not yet run on such a
  box).
- AppArmor off (`aa-enabled` says no; the kernel booted without it): the units' `AppArmorProfile=` does nothing, and
  the socket tables stay readable: the channel below remains. The profile loaded to complain only denies nothing
  either.
- AppArmor on and the profile not loaded: the broker's and the agent's units don't start (their line has no `-`).

The profile is written for AppArmor 3.0's rules. An earlier form of it ran on the rig (AppArmor on, enforce): the
broker, GitHub's server and the Slack connector under it, the socket tables unreadable. Its later rules (locks only on
a unit's own files, no tracing, the network counters) were written where AppArmor isn't available, and were checked on
the box, as was Claude Code `-p` under it (the rig has no Claude Code). If any of them fails under it, take the rule that fails it out (or the
`AppArmorProfile=` line out of both units), and the channel it closed remains (the owner's to decide on).

The file starts by deleting the table it then defines, in the same transaction (`table inet trigpoint {}` then `delete
table inet trigpoint`): loading it again replaces the table whole, so a row taken out of the file is out of force
after the next load, and an added one is in its place, never after an old `reject`. nft reads the file as
one transaction: a line that fails (a user named in it who isn't on this machine) changes nothing, the table already
loaded stays as it was, and the wall's unit fails, so nothing that requires it starts. At boot that means no table
and nothing walled running: make the missing user (Users, above) or take its rows out of the file, then
`systemctl restart trigpoint-wall`.

The walled units: the broker's and the agent's each name the table's set with `NFTSet=cgroup:inet:trigpoint:walled`,
and systemd (255 or later) puts the unit's cgroup in the set as it starts. Every Trigpoint unit (the daemon's, the
broker's, the door's, the agent's) `Requires=` and `After=` `trigpoint-wall.service`; the daemon's, the broker's and
the door's have `[Install]` `WantedBy=multi-user.target` (systemctl enable), the agent's has none: it starts only for
a run. Each has, as root (`+`), `ExecStartPre=` `trigpoint-wall-check
table`, which refuses the start unless the live table is the file's table: the check loads `/etc/trigpoint/wall.nft`
in a network namespace of its own and compares every chain, hook, set and rule, in order, so a table whose rows were
flushed, or that lost or gained one, isn't the wall. That check needs `unshare -n` and `nft -f` to work
on this machine (util-linux's unshare, as root): where they can't, it says so once in the journal, every walled start
is refused, and the timer doesn't restart the wall for it, which couldn't mend it. The broker's and the agent's
also `ExecStartPost=` `trigpoint-wall-check member UNIT`, which stops the unit unless its own cgroup is in the set
(systemd only warns when a unit's `NFTSet=` names a table that isn't there). The wall's own unit refuses to start on a
systemd older than 255, which doesn't read `NFTSet=` at all, so nothing walled starts there (255 is
required; no fallback). `trigpoint-wall-check` is the broker's `bin/trigpoint-wall-check` (standard library; it runs
`nft` and `systemctl` and nothing else).

Between starts, the timer runs `trigpoint-wall-check watch` every minute: a table gone (another package's `nft flush
ruleset`, a hand edit) or a running walled unit whose cgroup isn't in the set is said in the journal
(`journalctl -u trigpoint-wall-check`), and the wall's unit is restarted, which loads the table again and restarts
every unit that requires it, their cgroups back in the set; if the table can't be loaded, those units stop. Up to a
minute can pass between a flush and that. `trigpoint-broker status` says what the last check found (run as root it
asks nft itself): "the wall: loaded ...; trigpoint-broker.service is in the walled set".

To change the table: edit `/etc/trigpoint/wall.nft`, then `systemctl restart trigpoint-wall`. That restarts the
daemon, the broker, the door and the agent too (a reload empties the set, and a restart is what puts each unit back
in it): calls held at the broker and asks waiting are dropped (the agent is told; the daemon's record says so when
the broker starts again).

    # /etc/trigpoint/wall.nft, as deploy/wall.nft has it (the comments there say the same)
    table inet trigpoint {}
    delete table inet trigpoint
    table inet trigpoint {
      counter agent_refused {
      }
      set walled {
        type cgroupsv2
      }
      chain in {
        type filter hook input priority 0; policy accept;
        iif "lo" accept
        socket cgroupv2 level 2 @walled drop
      }
      chain out {
        type filter hook output priority 0; policy accept;
        oif "lo" ct direction reply accept
        socket cgroupv2 level 2 @walled meta skuid != { "agent", "trigpoint-tools", "trigpoint-tools-github", "trigpoint-tools-slack" } reject
        meta skuid "agent" ip daddr 127.0.0.1 tcp dport { 782, 783, 784 } accept
        meta skuid "agent" ip daddr 127.0.0.1 tcp dport { 786, 787 } accept
        meta skuid "agent" ip daddr 127.0.0.1 tcp dport 788 meta mark set 0x788 accept
        meta skuid "agent" ip6 daddr ::1 tcp dport { 782, 783 } accept
        meta skuid "agent" counter name "agent_refused" reject
        meta skuid "trigpoint-tools" ip daddr 127.0.0.1 tcp dport { 782, 785 } accept
        meta skuid "trigpoint-tools" reject
        meta skuid "trigpoint-tools-github" ip daddr 127.0.0.1 tcp dport 786 meta mark set 0x786 accept
        meta skuid "trigpoint-tools-github" reject
        meta skuid "trigpoint-tools-slack" ip daddr 127.0.0.1 tcp dport 787 meta mark set 0x787 accept
        meta skuid "trigpoint-tools-slack" reject
        meta skuid "trigpoint-egress" oif "lo" ip daddr 127.0.0.53 meta l4proto { tcp, udp } th dport 53 accept
        meta skuid "trigpoint-egress" oif "lo" ip daddr 127.0.0.1 tcp dport 782 accept
        meta skuid "trigpoint-egress" oif "lo" reject
        meta skuid "trigpoint-egress" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 168.63.129.16, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3 } reject
        meta skuid "trigpoint-egress" ip6 daddr { ::/96, ::ffff:0:0/96, ::ffff:0:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48, 100::/63, 2001::/23, 2001:db8::/32, 2002::/16, 3fff::/20, 5f00::/16, fc00::/7, fe80::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff } reject
        meta skuid "trigpoint-egress" meta l4proto tcp accept
        meta skuid "trigpoint-egress" reject
        meta skuid "proxy" oif "lo" ip daddr 127.0.0.53 udp dport 53 accept
        meta skuid "proxy" oif "lo" ip daddr 127.0.0.53 tcp dport 53 accept
        meta skuid "proxy" oif "lo" reject
        meta skuid "proxy" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 } reject
        meta skuid "proxy" ip6 daddr { ::/127, ::ffff:0:0/96, fc00::/7, fe80::/10, ff00::/8 } reject
        meta skuid "proxy" tcp dport 443 accept
        meta skuid "proxy" reject
      }
    }

What it does, plainly. It filters what each of these users sends, by the user that owns the socket, on every interface
and every protocol. The first rule passes a packet sent in the reply direction of a connection another process opened
to this one, on the loopback only: the broker's answers to the agent go out from port 783 so, a forwarder's to a server
from 786 or 787, squid's to a forwarder from 785, and would otherwise meet their user's last rule. A reply on any other interface (to a peer on another machine)
meets the user's own rows and is refused, so the agent, the broker and the servers answer nothing from outside this
machine, a connection's handshake included. Every packet a user sends on a connection it opened is
checked against its own rows, its first and every later one. Each user's last rule refuses everything else it sends:
any port, any protocol, UDP and DNS included, the local page (781) included. A socket of the broker's unit or the
agent's whose user isn't one of the four is refused everything it sends but loopback replies, so a process there that
changed to another user doesn't leave the wall. The input chain drops every packet that arrives on an
interface other than the loopback for a socket of those units, so nothing from another machine reaches what they
listen on (UDP included). The door's user (it reaches the daemon's page port and the model's API) and the daemon's
are not in the table: root's services, as is the proxy beyond its own rows.

What the agent's user sends that its rows refuse is counted in the table's named counter `agent_refused`: as root, `nft list counter inet trigpoint agent_refused`. A count that moves between runs is an agent that
tried somewhere it may not go. It isn't a row on the record: the broker would need rights over the wall to read it.
The wall's checks pass over the counter's numbers, which only grow.

What it doesn't do. On the loopback, what a walled user listens on can be reached, and answered, by any process the
table doesn't hold to rows (root's, the daemon's user's, the door's); the agent, the broker and the servers can't
reach it (their first packet is refused). A packet from another machine for an agent's process outside the agent's
unit still arrives (only its answer is refused): run the agent from its unit only (cron and at are closed to it,
above). It holds only the users and units it names: a server run as a user without rows here, outside the broker's
unit, reaches anything, so give every server's user its rows, its forwarder row and its place in the unit row's set
of users. It doesn't look inside what the proxy is asked for beyond the host. The broker holds every login and
reaches the proxy itself (its forwarders): the wall keeps the broker's unit to the proxy and the services' hosts, not
to one login per user. A server holds no login, and reaches only its own forwarder.

Nor does it hold a relay on this machine: a local service that sends on a walled user's behalf, as its own user,
which the table doesn't hold. systemd-resolved asked over D-Bus or its varlink socket sends a name the agent made up
to an outside resolver (`resolvectl query DATA.example.com`); so would the system bus, a local mail queue
(`sendmail`), a syslog that forwards, cron and at. The walled units close these themselves: no Unix
sockets for the broker (`RestrictAddressFamilies=AF_INET AF_INET6`), `/run/dbus`, `/run/systemd` (resolved's and the
journal's sockets), snapd's socket, the mail spool and `/dev/log` out of reach for the agent's unit, which needs Unix
sockets for its own child processes (DAEMON DEPLOY.md, the agent's unit), and `NoNewPrivileges=yes` (a set-id helper
such as `sendmail`'s or `crontab`'s gains nothing). What remains: a Unix socket in the abstract namespace (no path)
that a service listens on in the host's network namespace can still be reached from the agent's unit; check
`ss -xlp | grep ' @'` on the box lists none that relays, and don't run a log forwarder on this box. On the first
rig (Ubuntu 24.04 server) three were reachable: `@/org/kernel/linux/storage/multipathd` (multipathd's
command socket) and `@ISCSIADM_ABSTRACT_NAMESPACE` (iscsid's), which answer only root (each checks its caller's uid)
and send nothing for anyone else, and one named by a number (a process's own: `ss -xlp` names whose). A box with no
SAN storage needs neither service: `systemctl disable --now multipathd.socket multipathd iscsid.socket iscsid` takes
both sockets away. The path sockets the rig showed (OpenSSH's `/run/ssh-unix-local/socket`, polkit's agent helper,
uuidd's, multipathd's, acpid's) are out of the agent's unit's reach (`InaccessiblePaths=`), as is a world-writable
`/run/lock` (its own empty one, as `/dev/shm`).

What the units can't hide from each other: the machine itself, which
both share. A taken-over server and the agent, working together, can signal each other through it with no packet the
wall sees and no file either writes. Each way below is closed where the AppArmor profile is in force (The wall: the
socket tables), unless it says otherwise:

- the socket tables in `/proc/PID/net` (`tcp`, `udp`, `unix`): ports and addresses, an abstract name, a UDP socket
  connected to an address and port of a process's choosing with nothing bound or sent (six bytes at a time). The
  profile denies reading them; `SocketBindDeny=` is meant to keep both units from listening anywhere but the
  broker's ports where systemd is built `+BPF_FRAMEWORK` (not yet run on such a box).
- file locks: a lock on a file both can read (`/etc/os-release`) is a bit the other reads by trying it (the fix
  reviewer's 20 ms a bit). The profile lets a unit lock only what it writes of its own (its `/tmp`, `/var/tmp`,
  `/dev/shm`, `/run/lock`, the broker's state and the servers' homes, the agent's work folder and home), and the two
  units share none of those.
- terminal pairs: `/dev/pts` and `/dev/ptmx` out of both units' reach (`InaccessiblePaths=`).
- the network devices' counters (`/sys/class/net/*/statistics`, and `/proc/net/dev` with the socket tables): denied
  by the profile.
- tracing: no process of either unit traces another (`deny ptrace (trace)`). The agent's unit's end (agent-watch's
  exit, what the runner's verdict rests on for a run the harness ended on an API error: the daemon's DEPLOY.md) rests
  on no process of the agent's being able to trace agent-watch or the harness: the profile's deny, or Yama's ptrace
  scope at 1 or more (Ubuntu's default: a process traces only its own descendants), each is enough alone. The
  wall's start check, its minute check and `status` read `kernel.yama.ptrace_scope` and the profile's state and say
  plainly when neither is in place ("... can be forged"): then a process the agent leaves running can trace agent-watch
  and forge the unit's end. Keep it at 1 (`sysctl kernel.yama.ptrace_scope`; Ubuntu sets it in
  `/etc/sysctl.d/10-ptrace.conf`).
- the box-wide tables in `/proc` (`/proc/locks`, `/proc/sys`, `/proc/stat`, `/proc/loadavg`) and the cgroup tree's
  counters: out of sight (`ProcSubset=pid`, `/sys/fs/cgroup` inaccessible), whatever AppArmor says.
- inotify: a watch on a file both can read sees each time a process opens it. Neither unit can use inotify
  (`SystemCallFilter=` in both: the agent's since the box showed Claude Code `-p` 2.1.337 runs with it
  denied), so neither the agent nor a server taken over can signal the other that way. This one
  applies whether AppArmor is in force or not.
- dnotify (`fcntl(fd, F_NOTIFY, ...)`): the older way to the same, a watch on a folder. systemd's `SystemCallFilter=`
  can't look at a call's argument, so each side sets a seccomp filter of its own that refuses that one fcntl and
  lets every other through: the broker as `serve` starts (its servers hold it too), and the agent's `agent-watch`
  before the harness starts (every process of the run holds it; Claude Code runs under it). Where the filter can't be
  set (a machine other than x86_64 or aarch64), the agent's log says so and this channel remains.

What isn't closed, on one machine: the disk's free space (statfs: one side writes and deletes, the other looks),
timing (the CPU, the memory, the disk each takes), and other counters the machine keeps for everyone. A server taken
over working with the agent may find such ways; each is slow, needs both ends, and carries nothing the wall lets out.
Where AppArmor is off, the socket tables, locks, counters and tracing above stay open too: the wall's start says so.
That is the owner's to decide on for such a box.

Checked on the bench in a private network namespace (`unshare -n`): the table loaded twice is the table once; loaded
again with a row taken out, that row is out of force; a file naming a user the machine hasn't left the table already
loaded as it was (`tests/test_review_j8.py`). Earlier rounds checked the rows themselves with a TUN device standing
for an outside interface: with this table's rows a peer on the outside interface got no answer from a
server's or the agent's listener in their units; a process of the broker's unit running as a user the table doesn't
otherwise hold was refused the daemon's port and a root listener. IPv6, systemd's `NFTSet=`, the units' sandboxing and
squid weren't on the bench (no IPv6, no systemd, no squid): the checks on the box (Leak checks, below) cover them.

## The egress proxy

Squid, from Ubuntu's package, listening on the loopback only, on 785, as the user `proxy` (squid binds the port as
root, then runs as `proxy`). Squid rather than tinyproxy: squid refuses every method but `CONNECT` and matches each
host name exactly (`dstdomain -n`), where tinyproxy's filter is a regular expression on the host and passes a plain
`GET`.

    # installed without starting it: the package would start it on its own config (every interface, its default port) until
    # ours replaced it. policy-rc.d answering 101 tells the package's scripts not to start a service
    # one there already is kept as it is, and ours is taken away whether apt worked or not
    ours=; [ -e /usr/sbin/policy-rc.d ] || {
      printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod 0755 /usr/sbin/policy-rc.d; ours=1; }
    apt-get install -y squid; [ -z "$ours" ] || rm -f /usr/sbin/policy-rc.d   # one there before: left exactly as it was
    systemctl is-active squid                         # inactive: never started on the package's config
    install -m 0644 /opt/trigpoint-broker/deploy/squid.conf /etc/squid/squid.conf     # the whole file: none of the
    squid -k parse                                                                    # package's defaults
    systemctl enable squid; systemctl restart squid    # restart: a squid already running takes this config
    ss -ltnp 'sport = :785'                           # 127.0.0.1:785 only, squid

Ubuntu ships squid's AppArmor profile disabled (`/etc/apparmor.d/disable/usr.sbin.squid`): leave it so, or, if you
enforce it, give it `capability net_bind_service,` for 785, which is under 1024 (`aa-status | grep squid`).

What it lets through: `CONNECT` to port 443 of `api.github.com`, `uploads.github.com` and `slack.com`, by name; no
other host, no other port, no plain HTTP (`GET http://...` is refused, whatever the host), no IP literal (an address
isn't a name on the list: `CONNECT 169.254.169.254:443` is refused), and nothing a name resolves to inside this
machine's own networks or the cloud's metadata address. It keeps no cache and adds no header; its access log has the
host and port asked for, never a path or a header (a `CONNECT` carries none). The servers find it through
`HTTPS_PROXY` in their config (above): GitHub's server and the Slack connector each send `CONNECT` there for their
API's host and nothing else. A server can't reach anything without it: its rows allow only 785.

## The broker's unit

    install -m 0644 /opt/trigpoint-broker/deploy/trigpoint-broker.service /etc/systemd/system/trigpoint-broker.service
    systemctl daemon-reload

`deploy/trigpoint-broker.service`, line by line where it matters:

- `Requires=trigpoint-wall.service` and `After=` it, `ExecStartPre=+... trigpoint-wall-check table`,
  `ExecStartPost=+... trigpoint-wall-check member trigpoint-broker.service`, `NFTSet=cgroup:inet:trigpoint:walled`:
  the wall (above).
- `Wants=`, not `Requires=`, the daemon and squid: a daemon restart doesn't restart the broker, so its held calls and
  waiting asks go on (a check while the daemon is down is refused: fail closed). The daemon keeps each check's verdict
  by its request id over its own restart for half an hour (README: one judgement per call), so a check whose answer
  was lost is never judged twice across it, unless the daemon crashed between that check's row and the save that
  keeps its id (the save comes right after): then it is judged again, a second row (D17 says so in full).
  `StartLimitIntervalSec=0`, `Restart=always`, `RestartSec=2`: restarted however often it fails, never left failed.
- `AmbientCapabilities=` and `CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_KILL`: 783, and
  each server started as its own user and stopped (killed if it doesn't go). Bounded by the broker's own seccomp
  filter (below).
- `LimitCORE=0`, `UMask=0077`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectHome=yes`, `ProtectSystem=strict`,
  `ReadWritePaths=` its state and each server's home (each 0700 and its own user's, so the broker's user still can't
  enter it; add one for each server you add). A server you add has its home on the agent's unit's
  `InaccessiblePaths=` line too (D: The agent's unit), so the agent can't see into it.
- `InaccessiblePaths=` for every folder of another user it has no use for: the agent's `/srv/agent`, the daemon's root,
  the door's, the standby's, squid's logs, another stack's `/srv/trigpoint`, `/run/screen`; `ProtectProc=invisible` and
  `ProcSubset=pid`: no other user's processes, and only processes, in its `/proc`; `PrivateDevices=yes` with
  `InaccessiblePaths=-/dev/pts -/dev/ptmx`: its own `/dev`, and no terminal pairs (`PrivateDevices=` alone binds the
  box's own `/dev/pts` into the unit's `/dev`, shared with the agent's; neither server needs a terminal); no folder of
  the cgroup tree; `SocketBindDeny=any` with one `SocketBindAllow=` line for each of tcp:783, tcp:786 and tcp:787
  (systemd takes one rule a line): where systemd is built `+BPF_FRAMEWORK` it is meant to bind its own port and its two
  forwarders' and nothing else (not yet run on such a box; a port changed in the config is changed here too): elsewhere
  those lines do nothing, and the wall's start says so; `AppArmorProfile=trigpoint-walled`: the socket tables out of
  reach (The wall: the socket tables). In an unprivileged LXD container (the test rig's, 10 Dec 2026), the unit doesn't
  start while it masks `/run/systemd` (226/NAMESPACE): there a drop-in that lists its `InaccessiblePaths=` again without
  `-/run/systemd` lets it start, the rest in force (the agent's unit the same), and nowhere else:

      # only in an LXD container where the unit stops with status=226/NAMESPACE
      for u in trigpoint-broker agent; do
        install -d /etc/systemd/system/$u.service.d
        { echo '# LXD only: without -/run/systemd, every other path kept'; echo '[Service]'; echo 'InaccessiblePaths='
          printf 'InaccessiblePaths=%s\n' "$(grep -h '^InaccessiblePaths=' /etc/systemd/system/$u.service \
            | cut -d= -f2- | tr ' ' '\n' | grep -vx -- '-/run/systemd' | tr '\n' ' ')"; } \
          > /etc/systemd/system/$u.service.d/lxd.conf
      done
      systemctl daemon-reload
- `PrivateIPC=yes`, `TemporaryFileSystem=/dev/shm`, `InaccessiblePaths=-/dev/mqueue`: its own System V and POSIX IPC
  and its own `/dev/shm`, nothing shared with the agent past the wall.
- `InaccessiblePaths=-/run/dbus ... -/run/systemd ...` and `RestrictAddressFamilies=AF_INET AF_INET6`: no Unix
  sockets and no bus (`CAP_SETUID` also lets a process name any sender in `SCM_CREDENTIALS` on a Unix
  socket, which no filter sees). The `-` prefix skips a path this machine hasn't, rather than failing the start.
- `MemoryMax=2G`, `OOMPolicy=continue`, `TasksMax=512`: the broker and its servers share the 2 GB, and past it the
  kernel kills the process in the unit with the most memory, alone. Every JSON the broker reads is weighed before it
  is read, by its values (each string, key, number and container) as well as its characters:
  a request past 65,536 values is refused on the record (`trigpoint/unreadable_request`) and never read, and one
  under it waits for room in a 256 MB budget by its weight (8 bytes a byte, 1,000 a value); a server's line past
  1,048,576 values is never read, the call it answers told why; a tool list, all its pages, past 256 MB to read is
  refused. Scrubbing an answer takes up to 200 MB a MB of its text (194 measured, a CSV of two-digit numbers; 162
  through the broker at 7 MB; the box team 148 to 180) and up to 1,000 bytes a value (950 measured, an array of small
  numbers), JSON in its strings counted in, so each scrub is weighed so and reads no more values than it was weighed
  at: the broker holds its scrubs to about 1 GB at once (one that doesn't fit waits for the others to end, first come
  first served; one larger than that runs alone; an answer under 64 KB never waits and takes none of the budget), and an
  answer weighing more than 1.5 GB (7.6 MB of text, less with many values) is withheld whole before it
  is scrubbed, the agent told it is larger than the broker can read within its memory: the 32 MB a server's line may
  hold is taken, but at most 7.6 MB of text is ever scrubbed in one answer. A server that runs away is then normally the
  largest and the one killed, and the broker starts it again; the broker itself can still be the one killed (a large
  answer being scrubbed while a server grows), and then systemd starts it again (`Restart=always`): the calls in flight
  are lost and reported as for any restart. Honest answers stay far below that (GitHub's pinned server returns at most 1
  MB of a file). A server's stderr takes at most 5 s of CPU a minute to scrub (a piece within what is left of the
  minute's); past it its lines are dropped, and a line in its log counts them. The scrub's allowance (10 s and 25 s a
  MB, at most 480 s) bounds CPU, not wall time: on a loaded box, or behind other large answers queued for room, an
  honest call can wait longer than that, and longer than a harness waits for one call.

The capabilities: `CAP_SETUID` and `CAP_SETGID` let the broker start each server as its own user, and `CAP_KILL` lets
it kill a server of another user that doesn't stop when its input closes. On their own they would let a broker taken
over become any user, root included. So `serve` and `pin`, as they start and before anything else runs, set a seccomp
filter on the broker (`trigpoint_broker/confine.py`, standard library only: ctypes and prctl) that every
thread and every process it starts keeps, and that can't be taken off: the calls that change a user or a group
(`setuid`, `setresuid`, `setgid`, `setresgid` and the rest) take only the broker's own ids and those of the configured
servers' users (each one a server is run as: a configured user the broker wouldn't run a server as stops `serve` and
`pin` with that reason, so its ids are never in the filter), `setgroups` only an empty list, no user
namespace can be made (`unshare` and `clone` with `CLONE_NEWUSER` are refused, `setns` too, and `clone3` answers ENOSYS
so the C library uses `clone`), and a call from another ABI (32-bit, x32) is refused. A broker that holds either
capability and can't set the filter (a kernel without seccomp, a machine it doesn't know: it knows x86_64 and
aarch64) doesn't start. `CAP_KILL` still reaches any process (a broker taken over can kill the daemon, which its unit
then restarts).

Every child drops every capability before its program runs, with or without a user of its own, and sets
no_new_privs (`CapEff` 0 in its `/proc/PID/status`); a server with no `user` is refused while the broker holds any
capability as a user that isn't root, since it would run as the broker's user, which reads every login.
The child changes user first, then enters its home as that user, then sets its parent-death signal and
checks the broker is still its parent, so a server whose broker died while it started never runs. A
start that fails says why: the user change, the home, or the program. The servers run in the broker's unit, so they
share its private `/tmp` and IPC namespace, each seeing the others' files there only as their modes allow. A server
that stops reading its input for 30 seconds is restarted, so it never holds up the calls behind it.
Each server's stderr goes to `upstream-NAME.log` in the broker's state, scrubbed, and moves to `upstream-NAME.log.1`
past 8 MB (one older file kept, as `events.jsonl` does).

## Starting, the order, and upgrades

    # never agent: it has no [Install], and starts only for a run; the door's unit is enabled and started at
    # step 11, once it is installed
    systemctl enable trigpoint-wall.service trigpoint-wall-check.timer squid trigpoint-daemon trigpoint-broker
    systemctl start trigpoint-wall trigpoint-daemon squid trigpoint-broker

At boot the order is the units' own: the wall, then the daemon, squid and the door, then the broker. The agent's unit
never starts at boot: it has no `[Install]`, and the owner's runner starts it for each run (D: The agent's unit). A
restart of one unit: the daemon's doesn't restart the broker or the agent (they want it, they don't require it); the
broker's doesn't restart the agent (its calls are refused meanwhile, and Claude Code reconnects); the wall's restarts
every Trigpoint unit, and stops a running agent: its restart finds no new task and refuses, so a run's task is never run
twice (above).

An upgrade, as root: stop, swap the checkouts, put every unit back, restart (the daemon's and the broker's state are
untouched). Installing over an older deploy (a box where an earlier Trigpoint, or the door, already runs) is the same:
a unit file replaced takes effect only at its unit's next start, so each is restarted, never only `enable --now`,
which leaves a running unit on its old file and config:

    systemctl stop trigpoint-egress 2> /dev/null      # first, while the daemon runs: it tells what its open
                                                      # connections moved (a box that has the allowlist's proxy already)
    systemctl stop agent trigpoint-broker trigpoint-daemon trigpoint-door
    # the allowlist (DAEMON_SPEC D24): its proxy's own user, made before the new wall loads, since the wall names it
    # (nft refuses a table naming a user that isn't there, and every unit that requires the wall then stays down)
    id -u trigpoint-egress > /dev/null 2>&1 || useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin trigpoint-egress
    # a deploy whose daemon kept its files in /srv/trigpoint: moved to its own root now, before anything
    # starts it again, touching nothing else in /srv/trigpoint (another stack's, on some boxes); stops, moving nothing,
    # if any of the three is in the new root already
    if [ "$(stat -c %U /srv/trigpoint/state 2>/dev/null)" = trigpoint ]; then (
      for f in state place log.key; do
        [ ! -e /srv/trigpoint-daemon/$f ] || { echo "STOP: /srv/trigpoint-daemon/$f is there already: nothing moved"; exit 1; }
      done
      install -d -m 0755 -o root -g root /srv/trigpoint-daemon
      for f in state place log.key; do [ ! -e /srv/trigpoint/$f ] || mv -T /srv/trigpoint/$f /srv/trigpoint-daemon/$f || exit 1; done
      usermod -d /srv/trigpoint-daemon trigpoint
    ) || echo "the move stopped: read its line, and go no further until it is put right"; fi
    for d in trigpoint-daemon trigpoint-broker; do
      rm -rf /opt/$d.new; cp -a NEW/$d /opt/$d.new; chown -R root:root /opt/$d.new; chmod -R go-w /opt/$d.new
      rm -rf /opt/$d.old; mv /opt/$d /opt/$d.old; mv /opt/$d.new /opt/$d
    done
    # every unit, the table, squid's config and the apt hook from the new checkouts
    for u in trigpoint-wall.service trigpoint-wall-check.service trigpoint-wall-check.timer trigpoint-broker.service; do
      install -m 0644 /opt/trigpoint-broker/deploy/$u /etc/systemd/system/$u
    done
    for u in trigpoint-daemon.service trigpoint-door.service agent.service trigpoint-egress.service; do
      install -m 0644 /opt/trigpoint-daemon/deploy/$u /etc/systemd/system/$u      # then AGENT in agent.service again
    done
    install -m 0644 /opt/trigpoint-broker/deploy/wall.nft /etc/trigpoint/wall.nft
    install -m 0644 /opt/trigpoint-broker/deploy/squid.conf /etc/squid/squid.conf; squid -k parse
    install -m 0644 /opt/trigpoint-broker/deploy/80trigpoint-python /etc/apt/apt.conf.d/80trigpoint-python
    install -m 0755 /opt/trigpoint-daemon/deploy/trigpoint-door /opt/trigpoint-door/bin/trigpoint-door
    # the door's config is the owner's (never replaced here), but what agent.service lets Claude Code run at once
    # changes with the units: 4 subagents at once, so the main agent's call and theirs reach 5 in flight,
    # past the door's default 4 (an honest run with subagents is then refused at the door and reads 3). Each agent's
    # max_inflight is raised to 8 where it is lower, in place (the file keeps its owner, group and mode);
    # a value the door reads as a number ("8", 8.0) is kept if higher, one it can't read becomes 8
    python3 -I -c 'import json, sys
    p = "/etc/trigpoint-door/config.json"; c = json.load(open(p))
    def n(v):
        try: return int(v)
        except (TypeError, ValueError): return 0
    for a in c["agents"].values(): a["max_inflight"] = max(n(a.get("max_inflight", 0)), 8)
    f = open(p, "r+"); f.seek(0); json.dump(c, f, indent=1); f.write("\n"); f.truncate(); f.close()'
    stat -c '%U:%G %a' /etc/trigpoint-door/config.json      # root:door 640, as D installs it
    # drop-ins: every file systemd reads for a unit; one this DEPLOY didn't write (an older deploy's 60-trigpoint.conf)
    # still changes the unit: read it, and move it aside (kept, not in force), then daemon-reload
    for u in trigpoint-wall trigpoint-wall-check trigpoint-wall-check.timer trigpoint-daemon trigpoint-broker \
        trigpoint-door agent squid; do
      systemctl cat $u 2>/dev/null | grep '^# /' | grep '\.d/'
    done
    #   mv /etc/systemd/system/UNIT.service.d/NAME.conf /etc/systemd/system/UNIT.service.d/NAME.conf.off
    systemctl daemon-reload
    systemctl restart trigpoint-wall squid               # the wall's restart restarts every unit that requires it
    systemctl restart trigpoint-daemon trigpoint-broker trigpoint-door
    # the allowlist's egress proxy: its token (the daemon writes it as it starts), the agent's egress.env (no secret:
    # the proxy's address), then its unit. With no list signed it refuses every connection
    for i in $(seq 20); do [ -s /srv/trigpoint-daemon/state/egress.token ] && break; sleep 0.5; done
    install -d -m 0755 /etc/trigpoint-egress
    install -m 0400 -o trigpoint-egress -g trigpoint-egress /srv/trigpoint-daemon/state/egress.token /etc/trigpoint-egress/daemon.token
    install -m 0644 -o root -g agent /opt/trigpoint-daemon/deploy/egress.environment /etc/trigpoint/agent/egress.env
    systemctl enable trigpoint-egress; systemctl restart trigpoint-egress
    sudo -u trigpoint-tools /opt/trigpoint-broker/bin/trigpoint-broker status \
        --config /etc/trigpoint-broker/broker.json   # as the broker's user: every pin matches?

Pins made by an earlier deploy may not hold the server's whole entry in the broker's config: after this upgrade pin each server once
more (below), and until then each starts with a stand-in and its calls are refused.

A new GitHub server program or map needs a new pin (below) before its calls run again. After an upgrade that changes
the maps (each tool's `reaches_paths`), pin both servers again, as the broker's user (the pin block in The store, the pin
and the pass: `/opt/trigpoint-broker/bin/trigpoint-broker pin github` and `pin slack`, under its `setpriv` line),
reading the map change it shows, then restart the broker. Until it is pinned again each server's calls are refused.
The broker tells the daemon its pinned maps' hashes, and whether each pin matches, on its own route when it starts,
after each pin and whenever that changes (again every few seconds while the daemon doesn't answer), so
`trigpoint-daemon status` and the Limits page say only what the daemon's judge does with the map pinned now: after
the upgrade block restarts the broker on a changed map, that the broker refuses every call to that server until you
pin it again; once pinned, which calls each `ask` or `to` entry inside a repo catches, before any call. Only a
daemon whose broker has never started says what an entry does for a call judged at the repo and for one judged at a
path, and that which applies is known once the broker starts; a map on disk the daemon can't read, or
that isn't the one pinned, makes every tool count as reaching, and status says it isn't known until they match.
The upgrade block above also raises the door's `max_inflight`; the wall's checks and `status`
say plainly when it is below what agent.service's subagent cap needs.

From a deploy whose daemon kept its files in `/srv/trigpoint`: the upgrade's first block moves its own
three to its new root (`mv -T`, so each lands as itself) and points its user's home there, before the daemon starts
again, and touches nothing else in `/srv/trigpoint` (another stack's, on some boxes). The tokens it made are the same
files, so the copies made from them hold.

If that block stops because the new root already holds `state` or `place` (the Users block of Install, in order was
run first on this box): those are the empty folders it made. Look, and only if each is empty, take them
away and run the block again: `rmdir /srv/trigpoint-daemon/state /srv/trigpoint-daemon/place` (`rmdir` refuses a
folder with anything in it, so a daemon's state is never lost this way).

An older door's own folder (`/var/lib/trigpoint-door`) is kept as it is: the door reads its event log
(`events.jsonl`) again at each start, so a large one delays it (about 90 s for 1 GB before 784 listens, on the first
rig). Keep the log, however large: it is the door's only state. The door reads its active pauses, the
envelope's spend, the brain's and body's seals and the lift and seal nonces already used from it, so a door started on
a new log forgets them all: moving the log aside lifts every pause without a signed lift. The daemon's DEPLOY.md (The
runner) says what the log costs.

## The store, the pin and the pass (the owner, as the broker's user)

    for s in github slack; do                         # each server in the broker's config
      sudo -u trigpoint-tools TRIGPOINT_DAEMON=/opt/trigpoint-daemon \
          /opt/trigpoint-broker/bin/trigpoint-broker login add $s --config /etc/trigpoint-broker/broker.json
    done
    # each token at its hidden prompt: never on a command line, in a file, or in chat
    for s in github slack; do
      setpriv --reuid=trigpoint-tools --regid=trigpoint-tools --clear-groups \
          --inh-caps=-all,+setuid,+setgid,+kill --ambient-caps=-all,+setuid,+setgid,+kill \
          --bounding-set=-all,+setuid,+setgid,+kill env TRIGPOINT_DAEMON=/opt/trigpoint-daemon \
          /opt/trigpoint-broker/bin/trigpoint-broker pin $s --config /etc/trigpoint-broker/broker.json
    done
    # pin starts the server to read its tool list, as its own user: so with the unit's capabilities (sudo -u alone
    # can't change user, and pin refuses rather than run it as the broker's user)
    # read every tool it shows (the agent sees those descriptions), and what the map says of tools whose call
    # doesn't show where it acts (refused through the broker, or judged in the account the config names), then y
    sudo -u trigpoint-tools TRIGPOINT_DAEMON=/opt/trigpoint-daemon /opt/trigpoint-broker/bin/trigpoint-broker \
        pass grant --agent NAME --harness claude-code --out /srv/trigpoint-tools/state/new.pass \
        --config /etc/trigpoint-broker/broker.json
    systemctl restart trigpoint-broker                # it starts each server with its login once its pin matches
    install -m 0440 -o root -g agent /srv/trigpoint-tools/state/new.pass /etc/trigpoint/agent/broker.pass
    shred -u /srv/trigpoint-tools/state/new.pass

A server is given its login only when its program, the files it runs, its map, and its whole entry in the broker's
config (`command`, `args`, `env`, `pin_files`, `user`, `home`, `login`, `token_env`, `account`, `map`: every key the
config takes) are the ones the owner pinned (another script in Slack's args, a
`GITHUB_HOST`, another stored login or another account needs a new pin; `pin` shows the hash it pins as "started
as"): the broker checks them on the open program file it then runs, before the server starts. A server never pinned,
or whose program, files, map or entry changed (an upgrade, a Python update under Slack's connector, an edited
config), starts with a stand-in of
its login's shape instead, so it can list its tools for the owner to read, and its calls are refused; `status` and the
broker's journal say so, once, with the command that pins it. `pin` runs outside the broker's unit (no
private `/tmp`, not in the walled set; its server's user's own rows still hold it to the proxy), so it never gives the
server it starts the login either: it starts it with a stand-in of the login's
shape (`github_pat_` and random letters), reads its tool list, and stops it. A server's tool list doesn't
depend on its login (a fine-grained GitHub token, a Slack bot token); if one's did, the running broker, which starts
it with the real login in its unit, would find the list isn't the pinned one and refuse its calls.

`pin` shows every part of a served tool that changed since the last pin (its description, its name as shown and annotations, each
input field and each field's description: `+`, `-`, `~` lines; a tool's icons are said as changed, never printed),
and the whole tool when it is new to the pin. It refuses to pin while a served tool has an input field, at any depth,
that the map neither judges nor lists as naming no place (the entry's `known`, built from the server's code at the
pinned commit), or one whose schema is open in a way the broker can't follow (`additionalProperties`, a `$ref`, an
object that names no fields, an array whose items can be anything), and a running broker refuses every call to such a
server. `pin` says how many of the server's tools are listed to the agent: GitHub's server
runs with its default toolsets (`args: ["stdio"]`, no `--toolsets`), whose 46 tools the map serves, and the agent
is listed 44 of them: the two whose every call pays (`assign_copilot_to_issue`, `request_copilot_review`) aren't
listed, and a call to one is refused. To serve another toolset, add it to the server's args
(`--toolsets=default,NAME`), audit each of its tools against the server's code at the pinned commit (which of its
fields name where it acts, and what it does when one is left out), take `hide` out of those tools' entries in the map,
and pin again; until then the map keeps them hidden, and a call to one is refused as unknown.

Writing the agent's tool list: a GitHub read of a file (`get_file_contents`, `list_commits`, `get_file_blame`) is
judged at its repo (`github:OWNER/REPO`), since what it returns can come from anywhere in the repo (a symbolic link's
target, the repo's tree, its history): a list that names only a folder (`github:acme/site/docs/*`) doesn't let the
agent read there; name the repo. The writes that name a path are judged at each path they write and never at the
repo: `create_or_update_file` and `delete_file` at their `path`, `push_files` at each of its files' paths.
A `to` entry of a folder (`github:acme/site/docs/*`, or `github:acme/site/docs`, which covers its own files) admits a
call whose every path is inside that folder and refuses one with any path outside it (a push of `docs/a.md` and
`.github/workflows/x.yml` is refused whole); the repo's own entry (`github:acme/site`) admits every path in the repo,
`.github/workflows/` included. A refused write is proposed at its path's folder, never at the bare repo. A call names
20 places at most: `push_files` takes 20 files. The daemon's `new_dests_per_run` (5 by default) counts a write's
new places at their repo: six new files under a listed folder are one new place. The path inside a repo is compared with
its letter case (`docs/` isn't `DOCS/`), the owner and repo without; a repo's `.git` and a trailing `/` are dropped, and
an owner or repo with a trailing `.` is refused. `create_or_update_file` with `allow_symlink_write`, and
`update_pull_request_branch`, are refused as acting where the call doesn't say; the Copilot tools are `pay`, refused in
v0. `pin` and `status` list each of these.

A repo renamed or moved on GitHub keeps answering at its old name (GitHub redirects it): a list naming the old name
admits the new repo through it, and an `ask` entry naming one name doesn't ask for a call naming the other. Name both
in an `ask` list, or use a pattern over the owner's space.

Re-pin after every upgrade of the server's program, after a Python update (Slack), and whenever the broker says a pin
doesn't match. An upgrade of GitHub's server is an audit of the map too: build the map again from the new commit's tool
snapshots (`tools/make_github_map.py`), which stops on every input field the old map neither judged nor knew until
each is read in the server's code and named in its `AUDITED_NEW` (or mapped as a place); then pin, reading every
change it shows. A running broker restarts only the server you re-pinned. A server whose pin doesn't match is started
again every ten minutes, and the broker says in its journal, once, that its pin doesn't match and how to
pin it.

A pass lasts 30 days: `status` says so, and the broker's journal once, seven days before; grant a new
one the same way (it revokes the agent's old one for that harness, once the new one is written to `--out`: an
`--out` that can't be written refuses with nothing granted or revoked). v0 runs one agent on a box: `pass grant` refuses
a pass for another agent while one holds a live pass here (revoke it first), and `broker.pass` is readable by the
agent's own group only, which holds no other user.

## Backups

What to back up, and what never with what:

- the daemon's place (`/srv/trigpoint-daemon/place`): the disc, signed; export it from the Record page too;
- the broker's sealed logins (`/srv/trigpoint-tools/store/*.login`) and its store key (`store.key`) in two different
  backups, never one: either alone opens nothing, both together open every login. Or back up neither, and add the
  logins again after a restore (`login add`), which is what a lost store means anyway;
- never the passes (`/srv/trigpoint-tools/state/passes.json`) nor `broker.token`, `tools.token`, the daemon's
  `answer.key` or its log key in a backup the agent's side could read.

A restore of the broker's state brings back the passes as they were then, a pass revoked since among them. So the
restore's last step, before the broker starts, is always:

    sudo -u trigpoint-tools TRIGPOINT_DAEMON=/opt/trigpoint-daemon /opt/trigpoint-broker/bin/trigpoint-broker \
        pass revoke --all --config /etc/trigpoint-broker/broker.json
    # then grant the agent a new pass, as above

`pass revoke --all` revokes every pass the state holds; nothing restored can be used again.

## Claude Code

As root, with the release's daemon (`/opt/trigpoint-daemon`):

    # D: Claude Code's settings has the lines: the managed MCP file first, then harness-settings into a new file,
    # moved into place only when it ran well
    /opt/trigpoint-daemon/bin/trigpoint-daemon harness-settings --state /srv/trigpoint-daemon/state \
        --token /etc/trigpoint/agent/tools.token --broker 783 --pass-file /etc/trigpoint/agent/broker.pass

It prints the managed settings and, on stderr, the managed MCP file's one entry: the broker, `type: http` at `http://127.0.0.1:783/mcp`, its pass read at connect time by a header helper that
reads `broker.pass`. Make that the whole of `/etc/claude-code/managed-mcp.json` (root, 0644): no other server, and no
credential in it. The settings allow the broker's whole server (`mcp__trigpoint`, `mcp__trigpoint__*`), so every
call reaches the broker and is judged there, and the hook passes the broker's calls on (it is given `--broker-port
783`). The agent's unit sets `CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT` so an asked call can wait ten minutes for the owner.
Check: as the agent's user, `claude mcp list` shows `trigpoint` only. The rest of the agent's side (its unit, the door
to its model on 784, the hook) is in the daemon's DEPLOY.md.

## Other harnesses

`docs/harnesses/` has a card for the OpenAI Agents SDK, LangGraph, Strands and Hermes: the config, the pass, and what
to set (a call's whole wait above the broker's ten-minute ask wait, the harness's tracing off, its own approvals off
for the broker's tools). None of them has a hook: the broker is their one judge, so their MCP config must name the
broker only, and the agent's user must reach no service's credential (as here). Run one from the agent's unit, as
Claude Code is, in place of `claude`.

Once the broker holds the logins, the agent's user can read no service's credential: GitHub's token is in the
broker's store (its user's alone) and nowhere else; its server holds a stand-in.

## Leak checks after deploying

Run each and keep the output with the deploy notes:

- the wall at boot: `systemctl is-enabled trigpoint-wall trigpoint-wall-check.timer trigpoint-daemon
  trigpoint-broker trigpoint-door` says enabled for each, and `systemctl is-enabled agent` says static (no
  `[Install]`: it never starts by itself); after `systemctl reboot`, `nft list table inet trigpoint` is there,
  the units are active, and `nft list set inet trigpoint walled` lists the broker's unit's cgroup (and the agent's,
  while it runs). `systemctl show -p NFTSet` may print `[unprintable]`: the set's listing is the check;
- no wall, nothing walled: `systemctl stop trigpoint-wall` stops the broker, the daemon, the door and the agent with
  it; `systemctl start trigpoint-broker` then starts the wall's unit first (Requires=), which loads the table, so the
  broker never starts without it; with the table deleted by hand and the wall's unit left active
  (`nft delete table inet trigpoint`), `systemctl restart trigpoint-broker` is refused, by its own check (its journal
  says the table isn't loaded) and the broker stays down until it is; within a minute the timer loads it again and
  starts what requires the wall;
- `/opt/trigpoint-broker/bin/trigpoint-broker status` says the wall is loaded and the broker is in the walled set: as
  root it asks nft now (and says to run it as the broker's user for the rest, which reads the broker's own files); as
  the broker's user it says what the last check found, and when;
- as the agent's user: `ls /srv/trigpoint-tools` and `cat /srv/trigpoint-tools/store/store.key` are refused;
  `cat /proc/$(pgrep -u trigpoint-tools -f trigpoint-broker)/environ` and the GitHub server's are refused;
- as each server's user (`sudo -u trigpoint-tools-github`): `ls /srv/trigpoint-tools`, the store's key and every
  `*.login`, `broker.token`, the broker's `/proc/PID/environ` and the other server's are refused; `ps -o user= -p` of
  each server's process names its own user (`trigpoint-broker status` says which user each runs as);
- `grep -E 'Seccomp|NoNewPrivs' /proc/$(pgrep -u trigpoint-tools -f trigpoint-broker)/status` says 2 and 1 (the
  broker's filter is set), and each server's `CapEff` is 0;
- from another machine on the box's network, over IPv4 and IPv6, nothing a listener of the agent's or a server's
  user opens on the box (`0.0.0.0`, `::`) answers, TCP or UDP;
- in the agent's unit (`systemd-run -p NFTSet=cgroup:inet:trigpoint:walled --uid=agent ...`, or the unit itself):
  `curl -s http://127.0.0.1:783/mcp` answers 401 without the pass; `curl 127.0.0.1:781` is refused; nothing else on
  the loopback answers but 782, 783 and 784, and 786 and 787, which answer 403: the first attempt at each is a refused
  row on the daemon's record (`trigpoint/forwarder-github`, `broker: forwarder`), repeats counted on the record with it
  (D5: a row plus a count); `curl https://example.com` and `resolvectl query example.com` fail; `busctl --system list`
  fails; nothing written to `/dev/shm` by a server is there;
- as the broker's user: `curl -x 127.0.0.1:785 https://api.github.com` works (its forwarders reach the services
  through the proxy), and through the proxy `curl -x 127.0.0.1:785 https://example.com`, `curl -x 127.0.0.1:785
  http://api.github.com/`, `curl -x 127.0.0.1:785 http://127.0.0.1:781/` and `curl -x 127.0.0.1:785
  https://169.254.169.254/` all fail; as GitHub's server's user: `curl https://example.com` and `curl -x
  127.0.0.1:785 https://api.github.com` fail, and `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:786/api/v3/user`
  says 401 (its own forwarder, without its stand-in), and port 787 is refused by the wall;
- `crontab -l` and `at` as the agent's user are refused (`sudo -u agent crontab -l`), and `loginctl show-user agent`
  says `Linger=no`;
- no core file: `cat /proc/sys/kernel/core_pattern`, apport off;
- `ps -eo args`, `journalctl -u trigpoint-broker` and `journalctl -u trigpoint-daemon` hold no token, no pass and no
  open link; `/srv/trigpoint-tools/state` holds none (the store holds them sealed);
- the servers hold no login: `tr '\0' '\n' < /proc/PID/environ` of each server holds a stand-in
  (the login's prefix, then other characters), never the login; with a canary login in the store, the canary is in
  no server's memory (as root: `tests/procscan.py`'s look, every writable mapping read whole, run against each server's
  process after a few calls), arguments or files its user can read. The backstop (README) is defence in depth only:
  exact matches of a held login's listed forms, nothing more;
- the canary run: with a canary login (a made-up token of the real shape, never a real one: a classic and a
  fine-grained GitHub one in turn, and a Slack one) and the fake server in the config, the 200 tries of
  `tests/test_bench.py`'s leak test made against the box's broker, as the agent's user: no canary back to the agent,
  and none in the agent's environment, the disc, the daemon's state or the broker's state. On the bench that test runs
  today; a runner that points the same tries at a deployed broker is not built yet.
