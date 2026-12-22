# The agent's box: the daemon's part of the install

How the daemon is installed on the agent's box, with the tool broker, the door and the agent's unit. Phone
approvals (the phone page, the relay and web pushes) aren't in this release: their deployment is kept at the end,
under "Not in this release".

## The agent's box: users, and who owns what

**PREVIEW: run it on a test box first. This section is the box install with the tool broker, a preview in this
release.** The broker's DEPLOY.md (`broker/DEPLOY.md` in the release, `/opt/trigpoint-broker/DEPLOY.md` on the box)
is the box's list of steps, its "Install, in order" the one sequence to follow, with this file beside it. To install
the door (the part of the daemon that holds the model key) beside the daemon without the broker, follow the door's own
README instead: it runs the daemon's unit behind the door's wall instead of the broker's.

The box runs the daemon, the tool broker, the door (the agent's route to its model) and the agent, one agent to a box
(v0). The broker's DEPLOY.md (from its checkout, `/opt/trigpoint-broker/DEPLOY.md`) is the box's own list of steps:
its users, the ports, the wall that holds every one of them (`deploy/wall.nft`, loaded at boot by
`trigpoint-wall.service`), the egress proxy, core files and backups. Its "Install, in order" is the one sequence an
owner follows for the whole box, both files together; this one has the steps it points to here: the
place and its keys, the daemon's unit, the agent's side and the standby. The ports: 781 the local page, 782 the agent
port, 783 the broker, 784 the door, 785 the broker's proxy, 786 and 787 the broker's login forwarders (GitHub's and
Slack's), 788 the allowlist's egress proxy (the agent's way to the hosts the owner signed), all under 1024.

Its users: the **owner** (root, or an admin), the **daemon's** (`trigpoint`, which owns STATE, PLACE and the log key),
the **agent's** (`agent`, which runs Claude Code), the broker's and its servers' (the broker's DEPLOY.md), and the
**door's** (`door`, which holds the model's key). The agent's user is in no group that can read STATE or PLACE, and
its group holds no other user.

- The daemon's checkout (`/opt/trigpoint-daemon`), the disc's (`/opt/trigpoint-disc`, TRIGPOINT_DISC) and every
  folder above STATE and PLACE (`/srv/trigpoint-daemon` itself: root's, 0755; `state` and `place` in it the daemon's user's,
  0700, as the broker's DEPLOY.md makes them) are owned by root and not writable by the agent's user: the hook runs the checkout's
  Python as the agent, and serve sends the page's JavaScript from the checkout's `web/`.
- Claude Code is installed system-wide by root (`npm install -g @anthropic-ai/claude-code` as root, into a root-owned
  prefix such as `/usr/local`), never by the agent's user's own installer into its home, where it could swap the
  launcher for a version that reads no managed settings. Check `claude --version` says 2.1.295 or later:
  `onFailure: "block"` (the hook failing closed) needs it, and `requiredMinimumVersion`, which refuses an older one,
  is itself read only from 2.1.163.
- Updating Claude Code: the door knows the agent's harness by its seat, the caller's address and its
  User-Agent, which carries Claude Code's version. After an update the next run comes from a new seat: the door writes
  `second_seat` and `would_pause` (and later `seat_moved`), and the run reads 7 (`agent-verdict`'s exit 7, the door's
  watch flagged it: each exit is listed in the runner, under "The agent's side", below), as if a second caller had used
  the door's pass. So each update, between runs, as root:

      npm install -g @anthropic-ai/claude-code@VERSION          # root's prefix, as above
      sudo -u door /opt/trigpoint-door/bin/trigpoint-door /var/lib/trigpoint-door seat-reset AGENT
      # the door's next caller is the agent's seat: the next run reads as the harness, never as a second caller

  Keep the door's seats by address (its default, `seat_by` unset in its config): `seat_by: pid` makes every run a new
  seat (each run is a new process), and every run would read 7.

## The place and its keys

The place (the disc the daemon keeps) and its log key are made with the disc's own tools (its README), as root, with
`TRIGPOINT_DISC=/opt/trigpoint-disc`. The owner key is made and kept on the owner's own machine, never on the box: only
the log key and the place come here.

    # on the owner's machine: the owner key and the log key, then the place with the first signed limits (the tool
    # list among them: README, Tools, asks and the standby); then copy the place and log.key to the box
    trigpoint-disc keygen KEYS --disc NAME
    trigpoint-disc init PLACE --disc NAME --owner-key KEYS/owner.key --log-key KEYS/log.key --caps caps.json ...
    # on the box
    cp -aT PLACE /srv/trigpoint-daemon/place; chown -R trigpoint:trigpoint /srv/trigpoint-daemon/place; chmod 0700 /srv/trigpoint-daemon/place
    install -m 0400 -o trigpoint -g trigpoint log.key /srv/trigpoint-daemon/log.key; shred -u log.key

## The daemon's unit

    install -m 0644 /opt/trigpoint-daemon/deploy/trigpoint-daemon.service /etc/systemd/system/
    systemctl daemon-reload; systemctl enable trigpoint-daemon     # after the wall's unit (broker DEPLOY.md)
    systemctl restart trigpoint-daemon                # restart: one running from before takes the new unit

Then, once the unit is running, get the page's link yourself, in a terminal, as the daemon's user. Not in the block
above, and not from a script whose output is kept: the link lets one browser in, once, and a journal or a log would
keep it:

    sudo -u trigpoint env TRIGPOINT_DISC=/opt/trigpoint-disc /opt/trigpoint-daemon/bin/trigpoint-daemon open \
        --state /srv/trigpoint-daemon/state

`deploy/trigpoint-daemon.service` runs `serve ... --port 781 --agent-port 782` as the daemon's user with `python3 -I`
and `Environment=TRIGPOINT_DISC=/opt/trigpoint-disc`, with only
`CAP_NET_BIND_SERVICE` (bounded so), `NoNewPrivileges`, `ProtectSystem=strict` with its own folder writable,
`PrivateTmp`, `PrivateIPC` and `LimitCORE=0` (its memory holds the log key, `answer.key` and `broker.token`; serve also
marks itself not dumpable as it starts, so no core is written whatever `core_pattern` says). It `Requires=` and starts
`After=` the wall's unit, and refuses to start unless the table is loaded (`ExecStartPre=+... trigpoint-wall-check
table`): without the wall the agent could reach the page. It isn't walled itself: it sends web pushes and reaches the
relay. A restart of the daemon doesn't restart the broker or the agent (they want it, they don't require it); their
calls are refused while it is down.

**Give both ports numbers under 1024** (781 and 782), which only a user with CAP_NET_BIND_SERVICE can listen on:
then the agent's user can't hold the page's port while the daemon is down (a restart, an upgrade) and serve its own
page to the owner's browser, which would keep a service worker on the page's origin. Check that
`sysctl net.ipv4.ip_unprivileged_port_start` is 1024 (some container setups lower it). On an owner's own Mac, where
any user may listen on a low port, don't run the agent's user at all. The wall (the broker's `deploy/wall.nft`) lets
the agent's user reach 782 and never 781; its table, `table inet trigpoint`, replaces the one this file used to show. The tokens the agent holds
(`agent.token`, `tools.token`) work only on their own routes. The daemon's `answer.key` stays in its state folder,
readable by the daemon's user only; the hook holds only `answer.pub` (in its command, from `harness-settings`), so the
agent can't answer in the daemon's place while it is down.

## The agent's side

The agent's harness runs only from its unit, walled, with a clean environment; it reaches the daemon's agent port,
the broker, the door and the allowlist's egress proxy (788), which reaches only the hosts the owner signed, and nothing
else. Its files:

    install -d -m 0755 -o root -g root /etc/trigpoint/agent /srv/agent
    install -d -m 0750 -o agent -g agent /srv/agent/work
    # its log: a folder and a file root owns, which the agent's user can't write in or replace (systemd
    # opens it as root, by its name, at each start)
    install -d -m 0755 -o root -g root /srv/agent/log
    install -m 0600 -o root -g root /dev/null /srv/agent/log/agent.log
    install -m 0440 -o root -g agent /srv/trigpoint-daemon/state/tools.token /etc/trigpoint/agent/tools.token   # the hook's
    install -m 0440 -o root -g agent /srv/trigpoint-daemon/state/agent.token /etc/trigpoint/agent/agent.token   # propose
    # broker.pass: the broker's DEPLOY.md, The store, the pin and the pass

**The door.** The agent's model is reached only through the door, the part of the daemon that holds the model key
(trigpoint-door: the release's `door/` folder, and its README), on 784, as its own user, which holds the model's key;
the agent holds only the door's pass, and the door asks the daemon before it forwards each call (README, The door).
The door has no repository of its own. Its source is pinned, as GitHub's server is (`deploy/trigpoint-door.pin.json`:
`door/`'s tree id, with an archive of that tree and its sha256; `tools/repin_door.py` writes the pin, and CI fails
when it isn't `door/` as committed), and it runs from that source with the standard library only: no pip, no venv,
nothing fetched.

**The door's README made the door already** (the broker's "Install, in order", step 0): its model key, the
agent's pass, door.env and the door's config are in place. Leave them as they are, and never write the key file
(`/var/lib/trigpoint-door/anthropic.key`) again: what is left is to check the door's source against its pin and put
its launcher in place (the block below), then `door.token` and the unit (Then, below).

**From the release**, the one route (the door has no repository of its own, so there is no second clone). The release
holds the door in its `door/` folder, which the door's README links as `/opt/trigpoint-door/src` (its step 1), and
its pin in `daemon/deploy/`, so one clone brings both. As root on the box, one block: `door/` checked against the
pin's tree id (`tree` in `deploy/trigpoint-door.pin.json`, read from there: it changes with every pin), then the link
and the launcher. Not the pinned door, and the block stops there, changing nothing:

    (
      want=$(python3 -I -c 'import json; print(json.load(open("/opt/trigpoint-daemon/deploy/trigpoint-door.pin.json"))["tree"])')
      g=$(mktemp -d) || exit 1
      got=$(export GIT_DIR="$g" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
            git init -q && GIT_WORK_TREE=/opt/trigpoint/door git add -A && git write-tree)
      rm -rf "$g"
      [ -n "$want" ] && [ "$got" = "$want" ] \
        || { echo "STOP: /opt/trigpoint/door isn't the pinned door ($got): nothing changed"; exit 1; }
      echo "door/ is the pinned door ($got)"
      install -d -m 0755 -o root -g root /opt/trigpoint-door /opt/trigpoint-door/bin
      if [ -e /opt/trigpoint-door/src ] && [ ! -L /opt/trigpoint-door/src ]; then   # a door unpacked from an archive
        old=$(mktemp -d /opt/trigpoint-door/src.old-$(date +%Y%m%d%H%M%S)-XXXX) || exit 1
        mv -T /opt/trigpoint-door/src "$old/src" || exit 1
      fi
      ln -sfn /opt/trigpoint/door /opt/trigpoint-door/src
      install -m 0755 /opt/trigpoint-daemon/deploy/trigpoint-door /opt/trigpoint-door/bin/trigpoint-door
    ) || echo "the block above stopped: read its line, and go no further until it is put right"

The check hashes the folder's files as git would (a scratch index, git's own settings left out), so it needs no clone;
files the door's `.gitignore` names (compiled `__pycache__`) are left out of it, and `/opt/trigpoint` is root's, so no
other user can put one there. Where `/opt/trigpoint` is a clone, a shorter check does the same:
`git -C /opt/trigpoint rev-parse HEAD:door` prints the pin's tree id, and `git -C /opt/trigpoint status --porcelain
door` prints nothing. A door an earlier preview unpacked from an archive into `/opt/trigpoint-door/src` is moved
aside, never mixed in.

**Then**, as root: the daemon's token for the door, door.env made root's alone, and the door's unit for this box
(the broker's wall):

    install -m 0400 -o door -g door /srv/trigpoint-daemon/state/door.token /etc/trigpoint-door/daemon.token
    # door.env as the door's README wrote it (the URL and the pass, and OpenRouter's lines if you added them), now
    # root's 0600: only systemd reads it here, as root, for the agent's unit
    chown root:root /etc/trigpoint/agent/door.env; chmod 0600 /etc/trigpoint/agent/door.env
    install -m 0644 /opt/trigpoint-daemon/deploy/trigpoint-door.service /etc/systemd/system/
    systemctl cat trigpoint-door | grep '^# /'          # only the file above: move aside a drop-in from before (.off)
    systemctl daemon-reload; systemctl enable trigpoint-door
    systemctl restart trigpoint-door                  # restart, not enable --now: a door already running (an older
                                                      # one) keeps its old unit and config until restarted
    ss -ltnp 'sport = :784'                           # 127.0.0.1:784, the door

The door's config stays as the door's README made it. Its agent name and model are the ones to give agent.service
(`AGENT` in its `ANTHROPIC_BASE_URL`, and `MODEL-ID`: The agent's unit, below). As shipped, its `per_call_out` (8000) is
at or above agent.service's `CLAUDE_CODE_MAX_OUTPUT_TOKENS` (8000: a call asking more is refused by the door), and its
`max_inflight` (8) above agent.service's `CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS` (4: a call past it is refused): change
one, and keep the other in step.

How this differs from the door's README, which installs the door on a box without the broker, and why:

- The unit: this one, `deploy/trigpoint-door.service` here, `Requires=` the broker's wall (`trigpoint-wall.service`)
  and checks its table is loaded before the door starts; the door's README's unit requires the door's own wall
  instead. The broker's DEPLOY.md replaces the door's wall and unit with these.
- The launcher: this unit runs `/opt/trigpoint-door/bin/trigpoint-door`, root's, from the daemon's checkout (the block
  above installs it), and the door's README's runs the door's own `bin/trigpoint-door` from its source. Both run the
  same source, `/opt/trigpoint-door/src`, with `python3 -I`; the broker's install and its checks name this path.
- door.env: the door's README's file, kept as it wrote it (the URL and the pass), made root's 0600 (Then,
  above). Here systemd reads it as root for the agent's unit (`EnvironmentFile=`), and the agent runs only from its
  unit, so its user never reads the file; the file's URL line, read after the unit's own, is the same address. On the
  door's README's box the agent's harness is started by hand as the agent's user, so its group reads the file there
  (root's, 0640).

`deploy/trigpoint-door.service` runs the launcher (`python3 -I`, the source on its path) as the door's user, with
`CAP_NET_BIND_SERVICE` only, `LimitCORE=0`, no bus, its own `/tmp` and IPC; the door's own code doesn't yet mark
itself not dumpable, as the daemon and the broker do (still to add, in this repository's `door/`). The config is the door's own
example (`deploy/config.example.json` in the door's source, the one its README installs): 784, the daemon at
`http://127.0.0.1:781` (the door's token works only on its own route), the model's API, and the published prices of
its example model, which the day's spend is counted from (without prices, each call counts as a flat US$0.05). The
door's user isn't in the wall's table: it reaches the page port and the model's API, and needs DNS for the API's host.
The agent needs no DNS: its model is `http://127.0.0.1:784/...`, an address, an outside host's name goes to the egress
proxy (788), which looks it up itself, and the wall refuses it every other port but 782, 783 and 788.

**The allowlist's egress proxy** (DAEMON_SPEC D24; the daemon's README, "The allowlist"). The door's README made its
user, its token copy, the agent's `egress.env` and the sysctl (its step 4c), with a unit behind the door's wall, which
the wall's handing over stopped. Its unit for this box runs behind the broker's wall, whose rows let the agent's user
reach 788 (marked) and the proxy's user the resolver, the daemon's agent port and public addresses over TCP. The
unit starts only when `trigpoint-wall-check egress` finds those rows in force, exactly (a wall file from before the
allowlist stops it). As root:

    install -m 0644 /opt/trigpoint-daemon/deploy/trigpoint-egress.service /etc/systemd/system/trigpoint-egress.service
    systemctl daemon-reload; systemctl enable trigpoint-egress
    systemctl restart trigpoint-egress
    ss -ltnp 'sport = :788'                           # 127.0.0.1:788, the egress proxy

`agent.service` reads `egress.env` (`EnvironmentFile=-`, so a box without it yet starts the agent with no outside
host), so the harness sends every outside connection to the proxy, and the proxy lets through only what the signed
allowlist names. A box installed before the allowlist: broker/DEPLOY.md's upgrade block makes the proxy's user before
the new wall (which names it) loads, then installs its unit, its token and `egress.env`.

**Claude Code's settings.** As root:

    install -d -m 0755 /etc/claude-code
    # first the managed MCP file: the broker's one entry, and nothing else (harness-settings reads it to warn)
    python3 -I -c 'import json, sys; sys.path.insert(0, "/opt/trigpoint-daemon")
    from trigpoint_daemon.cli import broker_mcp_entry
    print(json.dumps(broker_mcp_entry(783, "/etc/trigpoint/agent/broker.pass"), indent=2))' > /etc/claude-code/managed-mcp.json.new \
      && mv -f /etc/claude-code/managed-mcp.json.new /etc/claude-code/managed-mcp.json
    # then the managed settings, into a new file moved into place only when the command ran well: a failed run never
    # leaves an empty settings file. It needs the running daemon, not the disc's library
    /opt/trigpoint-daemon/bin/trigpoint-daemon harness-settings --state /srv/trigpoint-daemon/state \
        --token /etc/trigpoint/agent/tools.token --broker 783 --pass-file /etc/trigpoint/agent/broker.pass \
        > /etc/claude-code/managed-settings.json.new \
      && mv -f /etc/claude-code/managed-settings.json.new /etc/claude-code/managed-settings.json
    # stderr says the rest, and warns of anything amiss: read it
    chmod 0644 /etc/claude-code/managed-settings.json /etc/claude-code/managed-mcp.json

The settings hold the hook before each MCP call (with `--broker-port 783`: a call to the broker's server passes on to
the broker, which judges it; any other server's call the hook judges), `allowManagedHooksOnly`, the shell denied, the
broker's whole server allowed. The managed MCP file names the broker only, `type: http` at
`http://127.0.0.1:783/mcp`, its pass read at connect time by a header helper (`python3 -I -c ...` reading
`/etc/trigpoint/agent/broker.pass`, which the agent's group reads, root owns): no credential is written into a file
every user can read. Check, as the agent's user from its work folder: `claude mcp list` shows `trigpoint` only, and
`claude mcp add` fails.

- A GitHub MCP server run under the hook (not through the broker) is named `github` in the managed MCP file: the
  hook judges GitHub's places (each path inside the call's own repo, and the broker's map's other rules) only under
  that name, and `harness-settings` warns of a server that looks like GitHub's under another.
- While `managed-mcp.json` exists, the servers in it are the only ones Claude Code starts (`--mcp-config` and plugin
  servers included), so an agent that writes its own `.mcp.json` or `~/.claude.json` can't start a command of its
  choosing. Every server in it is started by an absolute path to a program root installed,
  never `npx`, `uvx`, `bunx`, `pipx run` or a relative path; with the broker, the one entry
  is the broker's URL.
- The agent works in `/srv/agent/work`, outside its home. The managed settings deny every file tool in the agent's
  home, and in the `.claude` folder and `.mcp.json` of the folder Claude Code starts in: from there, its own settings
  (their `env`, `apiKeyHelper`), `~/.npmrc`, the npx cache or `~/.local`'s packages could start code as its user. They
  also turn Claude Code's auto memory off (the agent's memory is its disc). Root owns the agent's home's dotfiles that
  exist at install.
- The hook's token (`tools.token`) is the agent's to read: with it the agent can ask the daemon about any server's
  tool on the hook's route, the broker's servers included (`tools/check` for `github/get_me` gets a `ran` row, and an
  ask it makes shows "via hook"). Nothing runs from that: the hook only judges, and the broker's servers are reached
  only through the broker, which judges every call again with its own token. Such rows and asks are the agent's own
  noise on the record, never a call that ran.
- Until the broker holds the services' credentials, MCP servers run as the agent's user and their credentials are
  readable by it: `harness-settings` denies the shell (Bash, PowerShell) for that reason; `--allow-shell` is only for
  an agent whose MCP credentials its user can't read.

**The agent's unit.**

    install -m 0644 /opt/trigpoint-daemon/deploy/agent.service /etc/systemd/system/
    # edit AGENT in ANTHROPIC_BASE_URL to the agent's name in the door's config, and MODEL-ID (all four) to the door's
    # MODEL-ID; CLAUDE_CODE_MAX_OUTPUT_TOKENS stays at or below the door's per_call_out for the agent (8000)
    systemctl daemon-reload                           # never enable it: it has no [Install]

Nothing else is made for it: its first start, on a new box, runs the runner's task.

`deploy/agent.service` runs `claude -p` as the agent's user. It never starts by itself: it has no `[Install]`, so it
can't be enabled, and only the owner's runner starts it, for a run. As it starts it takes the task the
runner wrote: `/opt/trigpoint-daemon/deploy/agent-run take`, as root, moves `/srv/agent/task.md` to `task.run`, and
`agent-run run claude ...`, as the agent's user, gives `task.run` to Claude Code on its input, under
`deploy/agent-watch` (beside it: The runner, below). A start with no new
task (no plain file `task.md`) is refused, so a restart (the wall's unit restarted, by hand or by its timer's mend,
stops the agent's unit with it) never runs a task twice; the refusal's reason is in the journal (`journalctl -t
agent.service`) and in the agent's log. The unit names no `StandardInput=file:`: systemd opens such a
file for every Exec line, the first `ExecStartPre` included, before the move has made it, so a new box's first start
would fail. Its output goes to `/srv/agent/log/agent.log` (a file on this machine: never the journal,
which a box may forward elsewhere), in a folder root owns, which the agent can't write in. With:

- `Requires=trigpoint-wall.service`, `ExecStartPre=+... trigpoint-wall-check table`,
  `NFTSet=cgroup:inet:trigpoint:walled` and `ExecStartPost=+... trigpoint-wall-check member agent.service`: it never
  runs unwalled;
- `ExecStopPost=+... agent-verdict --note-end agent.service`: root notes how it ended, for the runner (The runner
  below);
- `RuntimeMaxSec=7200`: a run time limit, the owner's to set (two hours by default): past it systemd stops the run,
  which reads failed (6); set D's runner's give-up count to match;
- `SystemCallFilter=~inotify_init inotify_init1 inotify_add_watch fanotify_init fanotify_mark` with
  `SystemCallErrorNumber=EPERM`: no file watches, a channel between a server taken over and the agent closed (the
  box ran Claude Code 2.1.337 so: it runs, its watch refused); and dnotify's `fcntl(fd, F_NOTIFY, ...)`, which
  `SystemCallFilter=` can't tell from any other fcntl, refused by a seccomp filter `agent-watch` sets before the
  harness starts (Claude Code runs under it; where it can't be set the agent's log says so);
- a clean environment (`HOME`, `PATH`, `LD_PRELOAD` and `NODE_OPTIONS` unset), its model at the door
  (`ANTHROPIC_BASE_URL=http://127.0.0.1:784/a/AGENT/main`, the door's pass from `door.env`, root's 0600 file),
  Claude Code's other traffic off (`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`), `CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT`
  so an asked call can wait ten minutes for the owner, its output cap (`CLAUDE_CODE_MAX_OUTPUT_TOKENS=8000`, at or
  below the door's `per_call_out`) and its models (`ANTHROPIC_MODEL`, the small fast model under its old name
  `ANTHROPIC_SMALL_FAST_MODEL` and its new one `ANTHROPIC_DEFAULT_HAIKU_MODEL`, and `CLAUDE_CODE_SUBAGENT_MODEL`: each
  the door's MODEL-ID) held to what the door lets through, so its calls aren't refused there; and its calls in flight at
  once held under the door's `max_inflight` for the agent: `CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS=4` (a fifth subagent
  asked for at once is told it can't run, and the run goes on) and `CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH=1` (no subagent
  starts another), with `"max_inflight": 8` in the door's config (the door's own default is 4, and Claude Code's 20
  subagents at once: a call past the door's cap is refused, and a refusal fails the run, so an honest run with five
  subagents read 3, refused). With the cap, Claude Code's calls in flight reach 5 at most: the main agent's and one for
  each of four subagents. Real Claude Code 2.1.337 asked for 4, 6 and 8 subagents at once read 0 each time. The margin
  (8 against 5) is for the small model's calls alongside them; a call past 8 is still refused (3). Raise both together,
  keeping the door's cap at least the subagent cap plus 4. An upgraded box keeps its own door config: the broker's
  DEPLOY.md's upgrade block raises each agent's `max_inflight` to 8 where it is lower, and the wall's checks and
  `trigpoint-broker status` say plainly when it is below what agent.service's subagent cap needs;
- the lockdown against relays on this machine: `InaccessiblePaths=` `/run/dbus`, `/run/systemd` (the
  resolver's D-Bus and varlink sockets, the journal's and syslog's), `/dev/log`, snapd's socket, the mail and cron
  spools, `/run/user`; `NoNewPrivileges=yes` and `RestrictSUIDSGID=yes` (a set-id helper such as `sendmail`'s
  `postdrop` or `crontab` gains nothing); `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, Unix sockets only for
  its own child processes (Node makes socket pairs for a child's input and output: the hook). So
  `resolvectl query DATA.example.com`, `busctl`, `logger` and `sendmail` from inside the unit reach nothing that
  relays. An abstract Unix socket (one with no path) that a service of the box listens on is still reachable:
  check `ss -xlp | grep ' @'` lists none that relays (the broker's DEPLOY.md, What it doesn't do);
- `PrivateTmp`, `PrivateIPC`, its own `/dev/shm` and `/run/lock` (`/var/lock` is its link), no `/dev/mqueue`,
  `/var/crash` or php's sessions folder: no folder another user can write that it shares;
  the box's own services' sockets it has no use for out of reach (OpenSSH's `/run/ssh-unix-local`, polkit's,
  uuidd's, multipathd's, acpid's);
  `ProtectSystem=strict` with only its work folder writable (its log is written by systemd, as root, through the
  descriptor the unit is given), `ProtectHome=tmpfs` with its own home bound in,
  no capability, `LimitCORE=0`, and `MemoryMax`; `After=` and `Wants=`
  `apparmor.service`, so it never starts before its profile is loaded;
- every other user's folder out of sight, not only out of reach (`InaccessiblePaths=`: the broker's
  `/srv/trigpoint-tools`, each server's home `/var/lib/trigpoint-tools-NAME`, the daemon's root, the door's, the
  standby's, squid's, another stack's `/srv/trigpoint`, and `/run/screen`); other users' processes out
  of sight and only processes in its `/proc` (`ProtectProc=invisible`, `ProcSubset=pid`); its own `/dev` and no terminal
  pairs (`PrivateDevices=yes` with `InaccessiblePaths=-/dev/pts -/dev/ptmx`: `PrivateDevices=` alone binds the box's own
  `/dev/pts` into the unit's `/dev`, shared with every unit; Claude Code `-p` needs no terminal); no folder of the
  cgroup tree (`/sys/fs/cgroup`); no socket it binds (`SocketBindDeny=any`: it only connects), meant to be in force
  where systemd is built `+BPF_FRAMEWORK` (`systemctl --version` says; not yet run on such a box): on a systemd built
  without it (Ubuntu 24.04's) the line is read and does nothing, and the wall's start says so in the journal; and the
  socket tables (`/proc/PID/net`) out of reach under the AppArmor profile `AppArmorProfile=trigpoint-walled` (the
  broker's `deploy/trigpoint-walled.apparmor`, loaded by its DEPLOY.md: where AppArmor is off they stay in sight, the
  broker's DEPLOY.md, What the units can't hide from each other). A server added to the broker's config has its home
  added here too, on the `InaccessiblePaths=` line with the others.

The agent's user can't leave its unit by cron, at or a lingering user manager (the broker's DEPLOY.md, Users).

**The runner.** The owner's runner (root's, or a user of the owner's: never the agent) holds its own copy of
`runner.token`, made after the daemon's first start:

    install -m 0400 -o root -g root /srv/trigpoint-daemon/state/runner.token /etc/trigpoint/runner.token

Each run: the runner checks the agent's unit isn't running, marks the run open, writes the task, starts the unit and
waits for it to end, marks the run ended, and then reads how the run went, as root:

    D=/opt/trigpoint-daemon/bin/trigpoint-daemon; T=/etc/trigpoint/runner.token
    state=$(systemctl show agent -p ActiveState --value)
    case "$state" in inactive|failed) ;; *) echo "agent.service is $state: no run started" >&2; exit 1;; esac
    $D run start JOB --token $T --port 781
    install -m 0644 TASK /srv/agent/task.md
    t0=$(date +%s.%N)
    systemctl start agent
    i=0
    while state=$(systemctl show agent -p ActiveState --value); [ "$state" != inactive ] && [ "$state" != failed ]; do
        i=$((i + 1))
        [ $i = 3700 ] && systemctl stop --no-block agent   # past RuntimeMaxSec (7200 s) and then some: stopped
        [ $i -lt 3900 ] || break                           # still running: the verdict reads it so (6)
        sleep 2
    done
    t1=$(date +%s.%N)
    $D run end JOB --token $T --port 781
    /usr/bin/python3 -I /opt/trigpoint-daemon/deploy/agent-verdict --agent AGENT --since "$t0" --until "$t1" \
        --unit agent.service --door-dir /var/lib/trigpoint-door --door-src /opt/trigpoint-door/src
    rc=$?      # the run's verdict
    sleep 12   # the door's quota window (10 s) and the margin, waited out before the next run starts
    # agent-verdict's exit ($rc): 0 is the only good run; every other exit is a failed run.
    #   0  good: the door refused none of the run's model calls, its watch flagged nothing, it answered at least one,
    #      and the unit's main process ran within the run and ended well (Result=success, exit 0: so the harness
    #      didn't end on an API error)
    #   2  can't tell: the door's record can't be read or doesn't verify, or its quota can't be read from its source
    #   3  refused: a refusal row of the agent's at the door in the run, or in the door's quota window before it
    #   7  the door's watch flagged the run: a second seat or a seat moved (in the run or the quota window before
    #      it: another caller used the agent's pass, or Claude Code was updated without the door's seat-reset), the
    #      sensor's pause or would_pause, a model that isn't the sealed brain, a reply the door couldn't check
    #   4  no model call: the door answered none of the run's model calls (a late answer to a call forwarded
    #      before the quota window, an earlier run's, isn't one)
    #   6  the door's record is good but the unit's end isn't: still running, a failed result, a nonzero exit (the
    #      harness ended on an API error: is_error), a signal (agent-watch's own judgement) or its run time limit, or
    #      its main process didn't run between t0 and t1

The runner's wait has a timeout: it waits for the unit to end for as long as its run time limit and a little more (3700
polls of 2 s against `RuntimeMaxSec=7200`): then it stops the unit, and a unit that still hasn't ended reads as running
(6); a process that stops agent-watch (SIGSTOP) can make a run fail, never keep the runner waiting. After the verdict it
waits out the door's quota window and the margin (12 s) before the next run starts, so a refusal at the end of one
run never fails the next; if the door's `REFUSAL_WINDOW` grows, the wait grows with it.

A run is good only if every judge says good: the door's record and the unit's own end. The agent's user can make a run
fail (anything in its unit can), never make a bad run read good. The unit is checked before the start (a unit still
running, or still starting, from an earlier start is never taken for this run's), and after it. systemd
unloads a unit that ended well and that nothing refers to, and its result with it, so the unit notes its own end as it
stops: `ExecStopPost=+... agent-verdict --note-end agent.service` runs as root, outside the unit's walls, once the
unit's processes are gone, and keeps systemd's Result, its main process's exit and when it started and ended, in
`/var/lib/trigpoint-verdict` (root's alone; `--end-dir`). `agent-verdict --unit agent.service` reads that note: the
unit must have ended with Result=success and its main process with exit 0, and both its start and its exit must fall
between t0 and t1 (a start that never happened, a dependency that failed, leaves the last run's note in place: that
must never read as this run's). No note, or a folder that isn't root's alone, is a failed run (6).

The door's record: `agent-verdict` reads it as root from the door's own event log
(`/var/lib/trigpoint-door/log/events.jsonl`, in the door's folder: 0700, the door's user's, which the agent's user can
neither read nor write). Only rows whose chain checks out are read: `agent-verdict` checks it with the door's own code at its
pinned tree and the door's chain key, never a running door's say-so, and a log that doesn't verify is a failed run
(2). The door writes a row for each call of the agent's it sends and answers (`forwarded`, `response` with the API's
status), one for each call it refuses (`daemon_limit`, `model_refused`, `pin_refused`, `envelope`, `refused` for the
sensor's pause, `call_refused`, `auth_refused`, `endpoint_refused`, `request_invalid`, `upstream_missing`), and one for
each call that failed (`forward_unsent`, `forward_unsettled`, `reply_cut`, `relay_broken`, `upstream_unreachable`,
`upstream_redirect`, `client_gone`, `brain_mismatch`). Any refusal fails the run (3), not only the last: a refusal is
the door applying the owner's limits, and a process the agent started could make one small call the door answers after
the harness's own was refused, so the agent can make a run fail, and never hide a refusal. That is conservative: a
subagent's call the door refused fails the run even when the model then answered its last call.

What the door's record can judge. The harness and any process the agent leaves in its unit look the
same to the door (one pass, one address, the same names), so the door's record can't tell the harness's calls, or its
last call, from another's. Its part of the verdict judges only what the door can prove: a refusal (3, above); its
watch (7): a second seat or a seat moved (capped as refusals are, so read from the quota window before t0 too), the
sensor's pause or would_pause, a model that isn't the sealed brain (`brain_mismatch`, `brain_unreadable`), a reply it
couldn't check and withheld (`sensor_error`); and no call answered at all (4: no 2xx it read whole). It doesn't judge
upstream failures (a status outside 2xx: an expired key's 401, a 429, an overloaded 529; a stream that ended in an
error event; `forward_unsent`, `reply_cut`, `upstream_*`), nor a call it couldn't settle or hand back (one still open
at t1, `forward_unsettled`, `relay_broken`): real Claude Code leaves those in runs it recovered from (a connection
blip leaves `forward_unsettled` and `upstream_unreachable`; a call it timed out and made again is open at t1, and its
`relay_broken` follows), so failing on them fails good runs. Whether the harness ended on an API error, or on a call
it gave up on, is the unit's end: Claude Code ends `is_error` true on an error it didn't get past, agent-watch exits
3, the unit fails, and the run reads 6. Claude Code retries a 429 or a 529 by itself; a run that recovered reads 0.

The door's quotas. The door writes at most 20 refusal rows per agent name in each 10 seconds (its
`REFUSAL_WINDOW`; the window's first row always) and counts the rest, written as one `refusals_suppressed` row only
when that agent's next refusal comes after the window; its envelope rows and its upstream rows have a quota each of the
same shape (`rows_suppressed`), and `note_peer_refusal` writes one `call_refused` row per 10 seconds. So a refusal of
the harness's call can leave no row of its own, if 20 others came just before it: a flood of pass-less GETs from a
process the agent left running is enough. But it can only happen within one window after a row that was written. So
`agent-verdict` counts every row of those kinds of the agent's, whatever its lane, from one window (and a second, for
the door's rounding and the runner's clock read) before t0 to t1: a refusal flood in or just before a run fails it.
The window's length and the peer interval are read from the door's pinned source (`trigpoint_door/core.py`), never assumed: a
source where they can't be found is "can't tell" (2). A refusal the door can't put to an agent yet (a connection past
its cap, `connection_refused`; one cut mid-request, `connection_error`; a request line too long; a name in the URL
that isn't an agent's) it writes under the agent name `-`, with a quota of its own: a process the agent left running
can make the harness's own call one of those (by holding the door's connections), so `-`'s refusal rows count for the
run too, in the same span. That is conservative: on a box with more than one agent, another's stray call can fail
this agent's run.

Which rows are the agent's: each row names its agent (the AGENT of `ANTHROPIC_BASE_URL`, `/a/AGENT/main`) and, on a
call's rows, its lane. Claude Code sends every call (its subagents' and its small model's too) to that one URL, lane
`main`, so the answered calls `agent-verdict` counts (for 4) are those whose agent is AGENT and whose lane is `main`
(`--lanes`) or that carry none, between t0 and t1; refusals and the watch's rows are read across all of AGENT's
lanes. The door's quotas are per agent name, not per lane: the daemon's own
reserved jobs (the reflection, the walk), when they go through the door, must go under an agent name of their own,
never AGENT with a lane of their own (their refusals would fail the agent's runs, and a flood of the agent's could hide
theirs).

t0 and t1 are wall-clock times, and so are the door's row times: a clock step during a run (NTP stepping
the clock, or someone setting it) moves the window. The door's rows carry no other order a run could be read by (their
seq is the log's), so keep the box's clock disciplined (`timedatectl` says `System clock synchronized: yes`) and don't
set it by hand while the agent runs. Between runs too: the door's refusal quota, which keeps a
flood of refusals from filling its log, is timed by the wall clock (the door as pinned, `trigpoint_door/core.py`), so a step
back of more than its window (10 s, and the 1 s past it the verdict reads back over) between a flood of refusals and
the next run leaves the flood's rows timed after that run's t1 while the door still holds its refusals back: a
refusal of the run's own then leaves no row, so the door's part of the verdict can't see it (only the unit's end,
where the harness ended on it, then fails the run). What checks it: `timedatectl show -p NTPSynchronized`
says `yes` (systemd-timesyncd or chrony running), and `journalctl -u systemd-timesyncd` shows no step ("clock
changed") between runs; the runner can check both before each run and treat a step as a failed run.

The door's log has no rotation (the door as pinned never rotates or trims it): it only grows, by a few hundred bytes
for each model call and each refusal (the rig's reached 1.1 GB, 2.5 million rows, from refusal floods). So
`agent-verdict` reads it a line at a time, in constant memory (about 30 MB however large the log: 29-30 MB
on the rig's 1.1 GB log), and verifies only what is new: what it checked is kept, root's alone
(`/var/lib/trigpoint-verdict`, 0700, made on first use; `--state-dir`), as the offset it reached, the last row's chain
value, and the SHA-256 of the bytes before it. Each verdict hashes those bytes again and verifies the rows after them
(the rig: 2.6 s for 1.1 GB). A log that isn't the one last checked (moved aside, rotated, rewritten, tampered with) is
checked whole again before anything in it is believed (the rig: 28.5 s for 1.1 GB, once). The door's `head.json` is
read first (the door writes a row, then its head) and the log is checked up to the row it names: rows the door writes
meanwhile are left for the next verdict; a log that ends before the head (a cut tail) is a failed run (2).
If the kept state can't be written, the verdict stands and says the next one verifies the log whole.

What the log costs, plainly: disk, a few hundred bytes for each model call and each refusal, and more for a refusal
flood (the rig's 1.1 GB); about a second a GB for each verdict, and about 30 s a GB for a verdict that verifies it
whole (once after a change of the kept state); and the door's own start, which reads it all (about 90 s for 1 GB). Keep
it, however large: the log is the door's only state. The door reads its active pauses, the envelope's
spend, the brain's and body's seals and the lift and seal nonces already used from it at each start, so a door started
on a new log forgets all of those: moving the log aside lifts every pause without a signed lift, starts the day's
spend again at nothing, and lets a used nonce be used again. If the disk can't hold it, that is a reason to give the
door's folder more room, not to move the log. And never while the agent runs: the verdict
reads the log at the door's folder, so the part of a run written to a log moved aside isn't seen. Where the log at
the path is then gone, begins mid-chain or ends before its head, the run reads 2 (can't tell); a door started again
on a fresh log mid-run leaves a record of only what came after, and the verdict reads that part alone. Stop the
agent's unit and take its verdict first.

The unit's own end. `deploy/agent-watch`, the unit's main process (the agent's user, as the unit was before), streams
the harness's output to `/srv/agent/log/agent.log` as it comes (a run stopped midway leaves what it said) and exits 3
when the result opens with one of the door's fixed refusals or says is_error (how Claude Code reports an API error:
2.1.336's "API Error: Connection refused ..." and "... API Error: 401 ..." both say is_error true; the agent's own
words, "API Error" among them, never fail it), when the harness's output isn't the one result line Claude Code writes,
or 128 + the signal when SIGTERM, SIGHUP or SIGINT stopped it (never systemd's clean end). Any of those, a crash, or a
harness that exits nonzero ends the unit with a failed result, and the run fails (6). It runs as the agent's user, so a
process the agent leaves running can stop it or forge what it says (three rounds found such ways): that can fail a run,
and never make one good, because the door's record must say good too. Read `agent.log` for what the run said. A process
the run left behind that keeps the unit busy as it stops (one that ignores systemd's SIGTERM until the stop times out,
say) can make the unit's end read failed, so an honest run can read 6 (the door's record good, the unit's end not): that
fails safe.

What this doesn't catch, and what rests on the unit's end alone: whether the harness ended on an API
error (a 401, a 529 it didn't get past, a stream error), on a call it gave up on, or on a call that failed before it
reached the door; and whether any call was answered at all, once a process the agent left makes one small call the
door answers (that turns 4, no model call, into answered). The unit's end is agent-watch's exit, which runs as the
agent's user: a process able to forge that exit could pass such a failure off as a good run. None was found in the later
reviews (agent-watch reads the harness through a socket pair, traps the stop signals, and judges by is_error); Yama's
ptrace scope and the profile's `deny ptrace (trace)` close the known route on a real box: the unit's end can be trusted
while either is in force, and is forgeable where neither is (Yama's scope 0 and the profile not in force), which the
broker's wall check and `trigpoint-broker status` say plainly ("... can be forged"; the broker's DEPLOY.md: keep
`kernel.yama.ptrace_scope` at 1). The door's signed record still shows the failure
truthfully (the response rows with their status, the unsettled call, the broken relay), for anyone who reads it. A
call the door refused leaves a row of its own, or of the flood that took its row's place in the quota, and always
fails the run.

## A standby approver, if you add one

The standby holds an approver key, so it is a fourth user (`standby`), neither the daemon's nor the agent's, in no
group that can read STATE or PLACE, and the agent's user can't read anything of the standby's:

- Make its key as the standby user, in a folder only it can read (`install -d -o standby -m 700 /srv/standby`, then
  `trigpoint-disc keygen ... --out /srv/standby/standby` run as `standby`). Only `standby.pub` leaves that folder, to
  `add-standby`; `standby.key` is never copied, never in STATE, never on the agent's side.
- Its token is a copy of the daemon's `standby.token`, made by root, owned by the standby user and readable by it alone:

      install -o standby -m 600 /srv/trigpoint-daemon/state/standby.token /srv/standby/standby.token

  After a daemon reinstall that makes a new token, copy it again the same way. The agent's user can't read either copy.
- Run it from a unit root owns, as that user, against the page's port (the standby's routes are on it, not on the
  agent's):

      # /etc/systemd/system/trigpoint-standby.service
      [Unit]
      After=trigpoint-daemon.service
      [Service]
      User=standby
      Environment=TRIGPOINT_DISC=/opt/trigpoint-disc
      ExecStart=/usr/bin/python3 -I /opt/trigpoint-daemon/bin/trigpoint-standby --key /srv/standby/standby.key \
          --token /srv/standby/standby.token --port 781
      LimitCORE=0
      NoNewPrivileges=yes
      Restart=always
      [Install]
      WantedBy=multi-user.target

- The wall (the broker's `deploy/wall.nft`) rejects only the users it names, so the standby reaches 781 as written. Don't add the
  standby's user to the agent's rule, and don't let the agent's user run the standby unit.

## Check after deploying

- The journal holds no secret: under systemd, serve's output goes to the journal, so it prints the one-use link to the
  local page only to a terminal; under the unit it says to run `trigpoint-daemon open --state STATE`,
  which reads `OPEN_LINK.txt` (0600, the daemon's user's only) from the running daemon. Check with
  `journalctl -u trigpoint-daemon | grep -c 'open?t='`, which must say 0, and look for no `tpp_`, `github_pat_` or
  token file's text there either. The journal also says, at start, if the signed tool list can't be read (every tool
  call is then refused; the Today page says so too).

## Not in this release: phone approvals

Phone approvals aren't in this release, and nothing below is part of installing it. It is kept for when they come:
the phone page, the relay and web pushes, and how they were deployed for testing.

Two things go on the owner's Cloudflare account, on one host (the default is `app.trigpoint.xyz`):

| What | Where | What it holds |
|---|---|---|
| The phone page | Cloudflare Pages, at `https://app.trigpoint.xyz/phone/` | Static files only. Each build has a SHA-256 (`BUILD_SHA256.txt`), published so anyone can check the page they were served |
| The relay | A Worker with one Durable Object class, routed at `app.trigpoint.xyz/relay/*` | Sealed envelopes only, 64 KB each, 200 waiting at most, kept 7 days. Never a body in its logs |

Putting both on one host keeps the phone page's own origin as its only origin. It fetches the relay at `/relay/`, and
its passkey is bound to `app.trigpoint.xyz`.

### Build

    python3 tools/build_pages.py dist/pages        # prints the build hash
    (cd relay && node test_worker.mjs)             # the relay's tests

### Deploy (with the owner's go-ahead)

A Cloudflare API token with Workers Scripts:Edit, Workers Routes:Edit and Pages:Edit on the account and the
`trigpoint.xyz` zone, kept in a file and never pasted anywhere:

    # wrangler is pinned: only that exact release ever runs with the token
    export CLOUDFLARE_API_TOKEN="$(cat ~/.trigpoint/cloudflare.token)"
    npx --yes wrangler@4.170.0 pages project create trigpoint-app --production-branch main      # once
    npx --yes wrangler@4.170.0 pages deploy dist/pages --project-name trigpoint-app --branch main
    # then attach the custom domain app.trigpoint.xyz to the Pages project (dashboard, once)
    cd relay && npx --yes wrangler@4.170.0 deploy        # with the routes line in wrangler.toml uncommented

### Point the daemon at them

    trigpoint-daemon serve ... --relay https://app.trigpoint.xyz/relay \
      --phone-base https://app.trigpoint.xyz/phone/ \
      --phone-origin https://app.trigpoint.xyz --phone-rp-id app.trigpoint.xyz

### Check after deploying them

- `TP_BUILD_DIR=dist/pages python3 tools/build_pages.py --check https://app.trigpoint.xyz BUILDHASH`, with the
  build hash printed when you built, fetches every file the build lists and checks its SHA-256 and every header
  `_headers` sets on it (the CSP among them), and says "every file and header served is this build".
- Pair a phone: the six digits match on both screens. Pairing writes no row; the record shows the phone's passkey
  when the owner key adds it as an approver (a roles row on the lock log).
- Pass line 4 against the deployed Worker: drop an envelope carrying a planted marker inside its sealed text, then
  read the Durable Object's storage from the Cloudflare dashboard. It holds the envelope only.

### Web push

Built as option (a) of the hand-off: the daemon sends each push itself (RFC 8291, VAPID), one fixed body that says
only that something needs the owner, to known push services only. The relay never holds a subscription. Option (c),
pushes from the relay, is not built; it waits for the owner's choice.
