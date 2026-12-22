# Trigpoint daemon

The part around a Trigpoint disc: the lock and the witness. It holds the disc's log key and writes the disc's logs. It
never holds an owner key and never makes an approval. It shows the owner each decision on the local page, records the
approval the owner makes there, and enforces the limits the owner signed. Approvals from a phone are not in this
release: they come after the first release ("Phone approvals: not in this release", below). It keeps the agent's signed
instructions on the disc but doesn't hand them to the harness: the owner's runner puts them in place ("Known limits",
below).

Read `DAEMON_SPEC_V01.md` for what it does and why. The disc's own `SPEC.md` wins where they differ.

**PREVIEW: run it on a test box first.** The daemon and its box install are a preview in this release. The tool
broker (`trigpoint-broker`), which this README and DEPLOY.md name in places, ships in this release as a preview too:
its own checkout (`broker/` in the release), installed with its DEPLOY.md. The door, the part of the daemon that
holds the model key, is this release's `door/` folder (it has no repository of its own; DEPLOY.md pins it by its
tree id): with the broker, the broker's DEPLOY.md and this DEPLOY.md install it; without the broker, the door's README
installs it beside the daemon.

## What you need

- Linux: the daemon and the door run on Linux only (Ubuntu 24.04 is the system they are tested on). On a Mac, run them
  in a Linux VM with `mac/trigpoint-vm` (the root README, "On a Mac").
- Python 3.11 or later, standard library only, plus the disc's library (`trigpoint-disc`): installed, or a checkout
  named by `TRIGPOINT_DISC`.
- A disc made with `trigpoint-disc init`, and its log key. The owner key stays on the owner's own machine:

      trigpoint-disc keygen KEYS --disc NAME          # owner.key (keep it on its own machine) and log.key
      trigpoint-disc init PLACE --disc NAME --owner-key KEYS/owner.key --log-key KEYS/log.key --caps caps.json \
          --reflection reflection.json --harness my-harness=harness-file --brain my-model=brain-file --paper MAP.md=MAP.md

  (the disc's own README has every option; the format calls the model `brain` and the instructions `papers`, so the
  options are `--brain` and `--paper`). `reflection.json` is the reflection slot: when the agent reflects, how
  much it may propose, and where that lands: in this release, a trigger on new data with the shortest and
  longest gap between two reflections, for example `{"trigger": {"rows": 2000, "runs": 20, "notable": 5},
  "min_gap_s": 3600, "max_gap_s": 604800, "budget": {"usd_cents": 50}, "lands_in": "growth"}` (the cron form an
  older disc took, `"schedule"`, is refused now). The caps the disc starts with name at least one limit, for example a
  careful start: `{"day_cents": 200, "month_cents": 5000, "reply_tokens": 32000, "day_calls": 1000, "jobs": {}}`.
  The daemon's own defaults are 500, 10000, 32000 and 1000; any you leave out are held at those, marked "not signed
  yet" on every surface, until you sign limits that name them.
- For the tests: Node 18 or later, and Playwright for the browser run.

## Run it

There is nothing to install: the command is `bin/trigpoint-daemon` in this folder (put `bin/` on your PATH, or call it
by its path). It finds the disc's library installed, or in the checkout `TRIGPOINT_DISC` names:

    export TRIGPOINT_DISC=/path/to/trigpoint          # the disc's checkout, if it isn't installed
    trigpoint-daemon serve --place PLACE --log-key LOG.KEY --state STATE [--port 7781]

It listens on the loopback only (127.0.0.1, and ::1 where there is one) and prints a link for the local page when its
output is a terminal (under a service, whose output goes to the journal, it says to run `trigpoint-daemon open`
instead). The link carries a token made fresh at each start; the page then keeps a cookie and a second secret in its own
storage, sent with every call. To export the disc (for trigpoint-verify, or a copy to keep), use Export on the Record
page. Keep the same `--port` from the first start: passkeys made on the local page belong to `localhost:PORT`, and the
daemon refuses another port once one exists. Other commands talk to the running daemon:

    trigpoint-daemon open|status --state STATE                open prints a link that lets one browser in, once;
                                                              status lists waiting proposals' ids
    trigpoint-daemon approvers --state STATE                  approvers, and fresh decisions for passkeys waiting
    trigpoint-daemon pause --state STATE [--reason TEXT]      pausing needs no signature
    trigpoint-daemon run start|end JOB --token FILE [--port N]  a job's runner marks its runs (its copy of runner.token)
    trigpoint-daemon owner-approval FILE --state STATE        record an owner's approval made elsewhere
    trigpoint-daemon decision accept|decline ID --state STATE a proposal's decision, for an approver key elsewhere
    trigpoint-daemon approval FILE --state STATE              record that approval (no relay or browser needed)
    trigpoint-daemon lift show --state STATE [--keep] [--out FILE]  write the open lift of the pause in force (or
                                                              the decision to keep it) for an approver key elsewhere;
                                                              record the signed one with owner-approval
    trigpoint-daemon check-lifts PLACE                        check every lift in a place's daemon log
    trigpoint-daemon allowlist import [--hermes DIR] [--claude-code DIR] [--mcp FILE] [--scan DIR] [--hosts FILE]
                              [--from-record] [--state STATE] [--propose] [--json OUT]
                                                              propose the allowlist from an agent's setup and the
                                                              record; with --propose, one limits change to sign
    trigpoint-daemon allowlist propose FILE | add HOST[:PORT] | remove HOST[:PORT] | show | check HOST[:PORT]
                              --state STATE                   one limits change from an import's --json; one line in or
                                                              out; the list in force; what the proxy would do
    trigpoint-egress serve --token-file FILE [--port 788] [--daemon-port 782] [--who mark|uid]
                                                              the allowlist's egress proxy, as its own user (DEPLOY)

## Adding an approver

A passkey made on the local page ("Set up signing") waits as pending. It can approve nothing until the owner key adds
it:

    # 1. where the daemon is: writes a fresh decision for each passkey waiting, to
    #    STATE/owner-decisions/<id>.decision.json (each open for an hour)
    trigpoint-daemon approvers --state STATE
    # 2. copy that file to the machine with the owner key, and there check what it adds, then approve it:
    trigpoint-daemon check-decision <id>.decision.json   # the roles before and after, what's added and removed
    trigpoint-disc approve <id>.decision.json --key owner.key --out <id>.approval.json
    # 3. bring the approval back to the daemon's machine, and record it:
    trigpoint-daemon owner-approval <id>.approval.json --state STATE

Step 2's `check-decision` runs where the owner key is, so that machine needs this checkout and the disc's library
(`TRIGPOINT_DISC`, as above); it reads the file alone and never the owner key. The local page's Your phone page (its
approvers and passkeys) shows the same steps with each file's full path. A decision file goes once it is recorded or
expired. Two approver changes at once are fine: each roles change overtakes any other still open, so once one is
recorded the daemon makes the others again and rewrites their files in place; approve each file again with the owner
key. Removing an approver is the same, from the "Remove" button on the Your phone page; the owner key shows there as
"Owner key (also an approver)" when the roles name it as both. (When phone approvals come, unpairing a phone whose
passkey is still waiting withdraws that passkey's decision, so it can never approve.)

## Proposals, and putting them in

The place is the daemon's alone: only the holder of its log key writes it (the disc's SPEC section 16), and the
daemon sets it 0700 when it starts and keeps it, one daemon to a place. The agent (or its reflection pass) proposes
through the daemon, with its own copy of `STATE/agent.token`, which proposes and does nothing else:

    install -d -m 0755 -o root -g root /etc/trigpoint/agent
    install -m 0440 -o root -g AGENTGROUP STATE/agent.token /etc/trigpoint/agent/agent.token
    trigpoint-daemon propose --id ID --target paper:NAME|caps --file FILE --token /etc/trigpoint/agent/agent.token [--port 7782]

The agent's copies live in a folder root owns, readable by the agent's group: never copy into a folder the agent's
user owns, where a link it planted could turn the copy (run as root) against another file.

The daemon writes the proposal, checkpoints and signs it (20 an hour at most). It notices anything else that
changes the place, and never signs it: a lift, a decision or limits no approver signed count for nothing, and a place
changed by anyone but the daemon (and not left whole and signed with the log key) stops every call until you look.
Accepting a proposal says yes; putting it in is a second signature on the local page, listed under Needs you until it
is done:

- a limits proposal: the page shows every number the change makes, then you sign it;
- a paper proposal: you write the paper as it will be (it starts as it is now), then sign exactly that text.

From the command line, with an approver key on another machine: `trigpoint-daemon decision accept|decline ID`, then
`trigpoint-disc approve` there, then `trigpoint-daemon approval FILE`; `trigpoint-daemon put-in ID [--paper FILE]`
writes the change that puts an accepted one in, approved the same way. A lift from the command line: `trigpoint-daemon
lift show` writes the open lift's decision (the same one the local page shows); an approver key signs its hash where
the key is, with the disc's own library (`roles.LocalKey.from_file(KEY).approve(approval.decision_hash(decision))`,
written as `{"decision": ..., "approval": ...}`: `trigpoint-disc approve` signs the disc's own decisions only); and
`trigpoint-daemon owner-approval FILE` records it. Or lift on the local page. An accepted limits proposal with nothing
to put in (its limits are in force already, or not in a form that can be put in) can be closed from its page; so can
an accepted paper proposal you decide not to write in after all. A closed proposal is a row on the record and leaves
Needs you.

## Limits

The Limits page changes the day, month, reply and call limits, and under "Every limit" edits all of them as JSON:
a job's `models` and run limits (`run_cents`, `run_calls`, `run_s`), `runs_only`, `call_hold_cents`. Every change is
shown with each number it changes, then signed. A limit the disc doesn't name is a default, marked "not signed yet".

## Tools, asks and the standby

An owner approves changes, not everyday work (DAEMON_SPEC D17 to D23). The agent's tool list is a `tools` cap in the
limits: a call inside it runs and is recorded, one outside it is refused and recorded, and a run's refused calls make
one proposal at its end. A call tried while the agent is paused is refused and recorded too: one row a distinct call a
pause, the same call again counted onto the record when the pause is lifted or kept. The agent and its harness use the agent's port (`--agent-port`, default the page's + 1),
each with its own copy of its token, which root owns and the agent's group can read: `agent.token` to propose, `tools.token` for
the hook. For Claude Code:

    install -m 0440 -o root -g AGENTGROUP STATE/tools.token /etc/trigpoint/agent/tools.token
    trigpoint-daemon harness-settings --state STATE --token /etc/trigpoint/agent/tools.token

prints Claude Code managed settings, to install owned by root where the agent's user can't change them
(`/etc/claude-code/managed-settings.json` on Linux; merge with one you have), with `allowManagedHooksOnly` so the
agent's own settings can't add or replace hooks (`--user-settings` prints them for the agent's own
`.claude/settings.json` instead, which an agent that runs commands can rewrite): the list's tools
allowed, and a hook before each MCP call that asks the daemon and blocks the call unless the daemon says it runs
(`onFailure: block`, Claude Code 2.1.295 or later). Built-in tools (Bash, WebFetch...) aren't on the list.

On the door's README's box (no broker: its step 5 points here), the whole step, as root, with the paths that install
made: the hook's token copy, then the settings written to a new file and moved into place only when the command ran
well, so a failed run never leaves an empty settings file. It needs the running daemon:

    install -m 0440 -o root -g agent /srv/trigpoint-daemon/state/tools.token /etc/trigpoint/agent/tools.token
    install -d -m 0755 /etc/claude-code
    /opt/trigpoint-daemon/bin/trigpoint-daemon harness-settings \
        --state /srv/trigpoint-daemon/state --token /etc/trigpoint/agent/tools.token \
        > /etc/claude-code/managed-settings.json.new \
      && mv -f /etc/claude-code/managed-settings.json.new /etc/claude-code/managed-settings.json
    chmod 0644 /etc/claude-code/managed-settings.json   # stderr says the rest, and warns of anything amiss: read it

If `/etc/claude-code/managed-settings.json` holds settings of your own, merge them in before the move.

Pushes go to a paired phone, so, like phone approvals, they are not in this release. With a phone (the code is here),
proposals wait for one push a day (`trigpoint-daemon digest --hour 9 --tz UTC --state STATE`) and a pause pushes at
once. A standby approver steps in when you can't: it lifts a pause for a minute's burst of tool calls
(`calls_per_min`, a limit you signed) once in that limit's period (a run, or a day with no run open), and its lift
waives the burst for the rest of that period, as yours does, so the agent carries on to the end of its run and the
next run's burst pauses again. It keeps every other pause for you, a spend or calls limit for the day
included. Make its key where it will run, ask the owner key to add it with that scope only, and run it with its own
copy of `standby.token`:

    trigpoint-disc keygen --disc NAME --out standby --role approver --kind es256   # standby.key and standby.pub
    trigpoint-daemon add-standby standby.pub --state STATE                            # a decision for the owner key
    trigpoint-disc approve DECISION_FILE --key KEYS/owner.key --out approval.json     # where the owner key is
    trigpoint-daemon owner-approval approval.json --state STATE                       # the standby is added
    trigpoint-standby --key standby.key --token STANDBY_COPY_OF_standby.token --port 7781   # as its own user

Its hand-over rules are a `standby` cap in the limits (quiet hours, minutes unanswered, urgent jobs), signed like any
limit; with none, it never acts.

You enter them on the local page under Limits, in "Every limit … (edit as JSON)", and sign the change like any other
limit. The two blocks, as they sit in the limits (the full format is in `trigpoint_daemon/tools.py` and `standby.py`):

    "tools": {"own": ["github:acme"],
              "servers": {"github": {"get_issue":    {"class": "read",   "to": ["github:acme/*"]},
                                     "create_issue": {"class": "write",  "to": ["github:acme/*"]},
                                     "delete_repo":  {"class": "delete", "to": ["github:acme/scratch"], "ask": 1}},
                          "fetch":  {"get":          {"class": "read",   "any": 1}}},
              "limits": {"calls_per_min": 120, "sends_per_run": 20}},
    "standby": {"tz": "UTC", "quiet_from": 1320, "quiet_to": 420, "wait_min": 60}

The quiet hours are minutes after midnight in `tz`, 0 to 1439: 1320 to 420 is 22:00 to 07:00. `quiet_to`'s own
minute isn't quiet (07:00 above), so 0 to 1439 leaves out 23:59; v0.1 has no "all day" setting.

With the tool broker (`trigpoint-broker`, its own checkout, a preview in this release) in front of the agent's MCP
servers, run
`harness-settings --broker PORT --pass-file FILE`: the broker's whole server is allowed (`mcp__trigpoint`,
`mcp__trigpoint__*`), so every call to it reaches the broker, which judges it, a tool off the list included (a refused
row and a proposal); the list's tools of any other server stay allowed. The hook passes that server's calls on
without asking, since the broker
asks the daemon about each one itself, with the destinations its tool maps name; it does so only while the managed MCP
file, which root owns, names `trigpoint` as the broker on 127.0.0.1:PORT. So each call is judged once. The broker asks
with its own token, `broker.token` (root copies it for the broker's user only), on its own routes (`broker/check`,
`broker/ask`), so the agent's copy of `tools.token` can't share, use up or close an ask the broker waits on, and
sends `who` (its digest of the agent's pass and session) so an ask is shared only by one agent's identical calls. It
may tell the daemon it stopped a call itself (`refuse`: pin, dest, args, down, login, unknown, busy, checking): the
call is a refused row, never proposed; busy, checking and down pass, and the agent is told to make the call again;
login (no login held for the server) doesn't: the agent is told the server is unavailable until you add one. A call it held
past five seconds after the daemon let it run is asked about again by its id (`broker/confirm`) just before it is
sent, and stopped if you paused meanwhile or the list no longer lets it run; one the daemon couldn't answer about, or
couldn't mark stopped then, the broker reports stopped (`unconfirmed`) once the daemon answers. A call held after it
was let run is stopped (`pass`, `gone`) if the agent's pass is revoked or the agent hangs up before it is sent, and a
check whose answer was lost is asked again with the same request id (`rid`), which the daemon answers as it did: it
keeps each verdict by `rid` on disk as well as in memory for half an hour, so a daemon restart in between changes
nothing, and a stop by that `rid` writes no second row (one judgement per call). An ask two identical broker
calls share closes only when neither still holds it. A
call its map says pays (Copilot's tools, or another tool's call naming Copilot as a reviewer or an assignee, or mentioning `@copilot`)
is refused in v0. Only its route takes `refuse`: on the hook's route that is a bad call (400, a row with `why: bad`). A tool list may not name a server `trigpoint`. DAEMON_SPEC_V01.md D17 says it in full.

To try a call against the list by hand: `trigpoint-daemon tool-check --state STATE --server github --tool
get_issue --to acme/site` (it names the destination as the hook does, a path inside a GitHub repo in its own letter
case, GitHub's reads judged at the repo at the repo, and waits on an ask like the hook).

A destination is `server:value` as the hook names it from the call's input (a URL, in any field, is `web:` and its
host, `web:hooks.slack.com`, whatever the server): `github:acme/site` for owner `acme`,
repo `site` (write the value only in the call, never the `github:` part), compared without letter case, but for a
path inside a GitHub repo (`github:acme/site/docs/x`), which is compared exactly, as git does: `docs/` isn't `DOCS/`.
The Limits page and `status` say which of your signed entries this changed (an `ask` entry naming `docs/` no longer
asks for `Docs/`): re-sign if you meant every case. GitHub's reads of a file or its history (`get_file_contents`,
`list_commits`, `get_file_blame`, and the review comments placed by path) are judged at the repo, so name the repo
for them: a `to` entry naming a path inside the repo admits none of their calls. An `ask` entry naming a path inside a
repo asks for every call judged at that repo (or its owner) of a tool that can reach paths its call doesn't name
(`get_commit`, `pull_request_read`, `merge_pull_request`, `fork_repository`, `create_branch`,
`update_pull_request_branch`, the reads above...), and for a write or a delete at that path or at a folder above it
(a write at a folder's path replaces the folder whole). Which tools can reach is in the broker's map (with no broker
installed, no map is on disk, and every tool counts as reaching)
(`reaches_paths`, one per tool, decided from the pinned server's source); a tool the map doesn't mark counts as
reaching, and so does every tool while the map on disk isn't the one the broker pinned (the daemon checks its
sha256: the broker tells the daemon its pinned maps when it starts and after each pin). The Limits page and `status`
say for each such entry which tools it catches (DAEMON_SPEC D17); before the broker has started once, they say what
the entry does for a call judged at the repo and for one judged at a path, since which a tool's calls are isn't known
yet; while the broker says a server's pin doesn't match (after an upgrade that changed its map, until you pin
again), that the broker refuses every call to it.
A pattern
ending in `*` is allowed only inside your own space (`own`). A repo named one by one covers its own files. `any: 1`
lets a read tool read anywhere (the public web, for a reader), and is allowed on read tools only. `ask: 1` asks on
every call; `ask: [destinations]` asks only for those. Quiet hours are minutes after midnight in `tz`.

## The allowlist

The outside hosts the agent may reach are a `net` cap in the limits you sign (DAEMON_SPEC_V01.md D24;
ALLOWLIST_DESIGN.md has the design, PREREG_ALLOWLIST_V1.md the pass lines). A preview: its install lines have run on one
box (21 Dec 2026, a fresh Ubuntu 24.04 LXD container, systemd 255 without `+BPF_FRAMEWORK`), as the candidate stood that
day, before two later fixes; KNOWN_LIMITS.md, "The allowlist", says what that run covered. The agent's user reaches them
only through the allowlist's egress proxy, `trigpoint-egress` (`bin/trigpoint-egress`), its own OS user on 127.0.0.1:788
on a box, which asks the daemon about every connection, on the agent's port with its own token (`egress.token`, which
only the proxy's user reads), before a byte goes out or a name is looked up:

    "net": {"hosts": {"api.telegram.org": {},
                      "rpc.chain.example": {"down_bytes_day": 2000000000},
                      "node.chain.example:8545": {"up_bytes_day": 1000000},
                      "launch.example": {"ask": 1}},
            "limits": {"up_bytes_day": 100000000, "conns_per_min": 300}}

- Each key of `hosts` is one host and one port: `HOST` is port 443, `HOST:PORT` another. A name in lower case, ASCII
  (an international name in its `xn--` form), no trailing dot; or a public address (IPv6 in brackets). No wildcards,
  no private, loopback, link-local or cloud metadata address, no name of this machine or of a private network
  (`.internal`, `.local`, `.lan`, `.home.arpa` and their kin): the daemon refuses to sign those, naming the entry.
  Every entry is reached over TLS, through CONNECT: plain HTTP isn't carried in this version, and an entry with
  `http` is refused. At most 256.
- Per host, each optional: `up_bytes_day` and `down_bytes_day` (bytes the agent sent to it, and got from it, in a UTC
  day, the TLS stream's), `conns_day` (connections a day: one connection can carry many requests, which the proxy
  can't count inside TLS), `ask` (1: you allow each new connection once, as a tool's "ask every time").
- `limits`, for every host together: `up_bytes_day` and `down_bytes_day`, `conns_per_min`, `open_max` (connections
  open at once), `rows_per_min` (connections that are a row each; the rest of a minute's are one `net-count` row by
  host). Held at 100 MB, 4 GB, 300, 64 and 60 until you sign them, marked "not signed yet".
- No `net` cap: no host. A cap the daemon can't read refuses every connection, and Today says so.

What the proxy checks, before anything goes out: the caller is the agent's user (the wall marks its packets to 788);
the request is CONNECT (any other is refused, `plain-http`) and its head comes within 10 seconds and 16 KB; the daemon says the host and port are on the list, the agent
isn't paused and the day's limits have room (an unsigned name is never resolved); the ClientHello (put together from
as many TLS records as it takes, 16 KB at most) has one SNI name, the host asked for, and doesn't hide the name it
asks for (Encrypted Client Hello or ESNI is refused, `ech`); the daemon is asked again right before the outside
connection opens and before the first bytes go up; every address the name resolves to is public and not the box's own (one private, loopback,
link-local, shared or metadata address refuses it); it then connects to the address it checked, never looking the name
up again. It relays the bytes within leases the daemon gives (bytes each way and 30 seconds) and renews: a pause, a
limit reached, a list that no longer names the host, or the daemon not answering cuts the connection within the lease,
however the agent or the host reads (a cut drops what the kernel still holds for either side).
It never decrypts TLS: a connection's row has its host, port, address, start, end, bytes each way and why it ended,
never what was sent, and after the ClientHello it doesn't look at what the stream carries. WebSocket over TLS goes
through; plain HTTP, raw TCP, UDP and inbound connections don't.

The rows, in the calls log: `net` (a connection, when it ends, and each hour it stays open, its start a row or a
count), `net-refused` (the first time for each host, port and reason in a run, or a day with no run, 50 at most;
reasons include `not-listed`, `port`, `paused`, `over`, `rate`, `open-max`, `plain-http`, `not-tls`, `no-sni`,
`sni-mismatch`, `ech`, `too-long`, `private-address`, `dns`, `not-the-agent`, `state-unreadable`, `lost` with a count,
and `error-...`),
`net-count`, `refused-count` with `why: net` (the repeats, with each unlisted host's count), `net-late-close`,
`net-unreadable` (the totals of a time with the state unreadable, below), `net-counts-restarted` (the day's counts
started again from nothing, and why: a start with no `net.json` that isn't the first, or a state moved aside or
reset, with how many connections the proxy still had then) and `net-orphan-close` (the end of a connection the state
never knew, opened before it started again, with what the proxy measured, counted into today).
An address in an IPv6 form that carries an IPv4 one (mapped, the well-known NAT64 prefixes, 6to4, Teredo) is refused
outright, and both walls drop those prefixes for the proxy's user; a network's own NAT64 prefix can't be listed. Both
walls also drop the other ranges the proxy refuses where a fixed list can (`192.88.99.0/24`, site-local `fec0::/10`,
all of `2001::/23`, `3fff::/20`, and the SRv6 and dummy prefixes `5f00::/16` and `100:0:0:1::/64`, which IANA lists as
not globally reachable). The proxy looks a name up as an absolute name (with a trailing dot), so it never
falls back to the box's search domains.
A close the daemon can't take while it is down is kept by the proxy (1,024 at most) and sent, after a fresh hello,
when it answers again. As a backstop, a connection whose lease runs out with no word from the proxy is closed by the
daemon, 150 s after the lease's end (three leases and a minute), its whole lease counted, its `net` row ending `cut:
lease ran out with no word from the proxy`, its slot freed; when the daemon starts, every connection open on its
record gets that grace again from the start, so the daemon's own downtime never counts as the proxy's silence. A close
that comes after the backstop is one `net-late-close` row on the same connection, with what the proxy says moved
and the counted and corrected figures: today's counts come down to what moved (a refund only, following only counts
the proxy measured, never raised, the same day only), and there is no second ending row; a refusal closed late is a
`net-refused` row, its lease refunded to nothing. The grace at a start is given once per connection, so restarts can't
hold the backstop off. If the daemon can't read its `net.json` it refuses every connection (`state-unreadable`) and
leaves the file as it is, until you mend it, move it aside, or run `trigpoint-daemon allowlist reset-state --state
DIR` (which keeps it beside, renamed); the daemon looks at the file again every few seconds, so no restart is needed.
Meanwhile every refusal is counted in memory (by reason, the first 50 hosts each, the hosts past them, the repeats),
shown by `status`, `allowlist show` and the Limits page, and written as one `net-unreadable` row when the state is back
or the daemon stops, the proxy's own refusals (plain HTTP, a caller that isn't the agent...) among them; a close the
proxy sends meanwhile is answered "retry later", so the proxy keeps it and sends it once the state is back. A close
for a connection opened before the state was moved aside or reset is a `net-orphan-close` row. A host refused as not on the list shows
on the Limits page, unticked, each host once with how many times it was refused and when last, the most recent first
(200 hosts kept, those refused most often lately; at most 10 new hosts a minute enter the list, and past that a new
host is only counted, the page saying how many were left off. An agent can keep a host off this list, or push one off
it, by naming its own hosts. Any host can always be typed, and ticked lines are never pushed out): tick the ones the
agent needs and sign once, for those and any
lines proposed from the command line you ticked. A host that can't be signed (private, loopback, a local name) says
why and has no tick; a model's API has its warning and no tick (type it to sign it anyway). Signed, a host leaves the
list; removed and refused again, it comes back. Today has one plain line saying how many there are, and `allowlist
show` lists them. It never pushes, and isn't sent to a phone; the day's digest counts them.

Building the list, so you don't write it by hand: `trigpoint-daemon allowlist import` reads the agent's existing
setup and proposes lines, each with where it came from:

    trigpoint-daemon allowlist import --hermes ~/.hermes --claude-code ~/work --scan ~/work/bot \
        --state STATE --propose

`--hermes` reads Hermes's `config.yaml` (every value that is a URL, by its key path) and `.env` (a URL or a host under
a name ending `_URL`, `_BASE_URL`, `_HOST`, `_ENDPOINT` or `_API_BASE`, and Telegram's, Discord's, Slack's and GitHub's
login names, never their values; no other value is read); `--claude-code`
Claude Code's `.mcp.json`, `.claude.json` and settings (WebFetch domains, the sandbox's allowed domains); `--mcp` an
MCP file; `--scan` URLs in code (the OpenAI Agents SDK, LangGraph, Strands name their hosts there; LangGraph's
`langgraph.json` names its `.env`); `--hosts` a plain list; `--from-record` the hosts the proxy refused, with how many
times and when last. It prints hosts and ports only (never a URL's path, query or user part, and nothing that isn't a
host: a URL with an `@` after its host part, or a host part that isn't exactly `HOST[:PORT]`, is "(a URL that doesn't
parse cleanly)"; a `--hosts` line that isn't a host is "line N isn't a host"), and leaves out, saying
why, a model's API (the agent reaches its model through the door), this machine, private addresses and names, wildcards,
plain `http://` and `ws://` URLs. It reads only inside the folders it is given: a link out of one isn't followed, and
each source is labelled by its real path. It
reads files the agent may have written, so what it proposes are suggestions to read and tick: every line shows its
source (the file and line, or the record; never a key, a rule's text or a server's name), and none starts ticked,
from any source. Nothing is on the list until you tick it and sign. `--propose` (or `allowlist propose FILE` with its
`--json`) keeps every line on Today under Needs you, each with its own tick and a "Tick all from FILE" button for each
file it came from, until you tick what you want and sign once there (the page opens a fresh decision for the ticked
lines), or drop it; `--tick HOST` ticks one here (a line already waiting is ticked as it waits, its settings and all:
a tick is never typing), and opens a decision holding the ticked lines, which you sign with an approver key within
ten minutes. Only a host you type starts ticked: `allowlist add HOST[:PORT]` (and `remove`, for one line each), or the
host field on the Limits page. A model API's host is warned of before it is
signed, wherever it came from. A proposal sent from the command line (or from the Mac) is cut to what one call to the
daemon takes: the ticked lines first, then the rest in turn across their files (your plain lists first, code read for
URLs last), so one large file can't push the others out, with a note naming each file cut and what was kept. `allowlist show`
lists the list with today's counts; `allowlist check HOST[:PORT]` says what the proxy would do;
`allowlist reset-state` starts again a `net.json` the daemon can't read (above). The Limits page shows
the list, today's counts and the limits held by default; it warns of a model API's host on the list (the door's
limits don't cover a model reached there), from a list of model APIs that is a best effort and can't be complete. An
entry written `HOST:443` means `HOST` everywhere: check, show, the page, add and remove find it either way.

`harness-settings`, with a list signed, allows Claude Code's WebFetch for each host on it (port 443, no ask) and sets
`skipWebFetchPreflight`, so WebFetch doesn't ask `api.anthropic.com` about each domain first. On the box the harness
gets the proxy's address from `/etc/trigpoint/agent/egress.env` (installed from `deploy/egress.environment`:
`HTTPS_PROXY` and its kin, `NO_PROXY` for the loopback). The install: the door's README, step 4c; with the broker, DEPLOY.md, "The allowlist's egress proxy".

## The door

The door is the part of the daemon that holds the model key: it runs beside the daemon as its own process and OS
user, from this release's `door/` folder (its README, door/README.md, installs it on a fresh box beside the daemon). The
agent's harness reaches its model only through it. It asks the daemon before it forwards each call and settles it
with the cost after,
over 127.0.0.1. If the daemon can't be reached, no call goes out. A call refused after the check, or never sent,
holds nothing; an error reply counts as a call at no cost.

STATE is the daemon's user's alone (mode 0700, set again at every start), so the door and the runner each get their
own copy of their token, made once after the daemon's first start:

    install -m 0400 -o DOORUSER   STATE/door.token   /etc/trigpoint-door/daemon.token
    # in the door's config:  "daemon": {"url": "http://127.0.0.1:7781", "token_file": "/etc/trigpoint-door/daemon.token"}
    install -m 0400 -o RUNNERUSER STATE/runner.token /home/runner/runner.token
    # the runner then marks runs with its copy, and never reads STATE:
    trigpoint-daemon run start trip --token /home/runner/runner.token --port 7781

The runner is on the owner's side, never the agent. In v0.1 it also puts the agent's signed instructions where the
harness reads them: `run start` doesn't (Known limits, below). `runner.token` marks runs and nothing else;
`door.token` asks, settles and releases, and nothing else. Neither opens the local page.

## Phone approvals: not in this release

Approvals from a phone (pairing a phone, the phone page, its relay and web pushes) are not in this release: they come
after the first release. In this release, approve on the local page or with an approver key file. The code is here, and its tests
run on one machine: as shipped, the daemon serves the phone page and a stand-in relay itself, on this computer, with a
browser standing in for the phone. A phone on another network can't reach that. A real phone would need the deployed
phone page and relay (DEPLOY.md, "Not in this release: phone approvals"), and the daemon started with all four of
`--relay`, `--phone-base`, `--phone-origin` and `--phone-rp-id` (DEPLOY.md has the line). The Your phone page says
so when its code points at this computer.

## Tests

    python3 -W ignore -m unittest discover -s tests   # unit, HTTP, phone, door link
    # the disc's library is TRIGPOINT_DISC, or the release's ../disc; the door's tests use TPD_DOOR_SRC, or the
    # release's ../door, and skip, saying so, when neither is there;
    # TRIGPOINT_RELAY_URL=http://127.0.0.1:8799 runs the phone tests through the Worker (wrangler dev --local)
    NODE_PATH=$(npm root -g) node tests/e2e.js                        # both pages, with virtual passkeys (Playwright)
                                                                      # (TPD_E2E_PORT picks its port)
    (cd relay && node test_worker.mjs)                                # the relay Worker
    NODE_PATH=$(npm root -g) node tests/e2e_allowlist.js               # the allowlist's page items (Playwright)

The allowlist's tests (`test_allowlist_*.py`, PREREG_ALLOWLIST_V1.md AL1 to AL31) run its proxy against fake hosts on
127.0.0.1, with a TLS test certificate made by `openssl` at test time, and daemons of their own: 20 ports, the kit's
`port(7800)` to `port(7819)`, moved by `TPD_TEST_PORT_BASE` as the kit's others are (21620 to 21639 with the base
21600), and AL24's Claude Code case one of the kit's free ports. The browser test, `e2e_allowlist.js`, takes one port
and the next one up: `TPD_E2E_PORT`, or `TPD_TEST_PORT_BASE` + 85 when that is set, or a random one from 17781 to 18780.
Run as root with nft, the Python tests also connect to the proxy as another user (`nobody`), and load every table (both
walls, and AL26's table walling that user) only in a network namespace of their own, never this machine's; the upgrade
test (AL29) runs in mount and network namespaces of its own, over a copy of `/etc`. AL24 runs curl, Python's urllib,
requests and httpx, Node's fetch and Claude Code where they are installed, and skips each that isn't.

The ports: the unit tests listen on loopback only, on fixed ports from `TPD_TEST_PORT_BASE` + 7 to
`TPD_TEST_PORT_BASE` + 104 (the default base is 7780, so 7787 to 7884). On a shared machine, set `TPD_TEST_PORT_BASE`
so that whole range is free (CI uses 19100: 19107 to 19204). Each browser run (`e2e.js`, `e2e_allowlist.js`) uses
one port and the next one up: `TPD_E2E_PORT`, or a random one from 17781 to 18780 (`e2e_allowlist.js` takes
`TPD_TEST_PORT_BASE` + 85 when that is set and `TPD_E2E_PORT` isn't).

## Known limits

These are the daemon's; the root KNOWN_LIMITS.md has the rest.

- **It keeps the instructions; it doesn't hand them to the harness.** The daemon keeps the agent's signed instructions
  on the disc, and the record's seal rows fingerprint them, but nothing in it (`run start` and `run end` included)
  writes them where the harness reads them. The owner's runner (or the owner) installs them there, such as Claude
  Code's managed CLAUDE.md, and again when a change to them is put in. So a seal records the instructions signed on
  the disc, not what the harness read. Delivering them to the harness comes next.
- **The agent reaches its model, the daemon, and the hosts its owner signed.** On the box, the wall lets the agent's
  user reach the door (its model), the daemon's agent port and the allowlist's egress proxy, which lets through only
  the hosts and ports the signed allowlist names ("The allowlist", above), and with the broker GitHub and Slack
  through their MCP servers. The root KNOWN_LIMITS.md, "The allowlist", says what the allowlist doesn't do: it bounds
  where the agent's connections go, not what they carry.

- **Every refusal is on the record, but repeats as a count.** A refused call (on the hook's route, the broker's, the
  door's, or while paused), each of the door's own refusals, and the daemon's own (a path the agent's port doesn't
  serve, a token that isn't the route's, a proposal the disc refuses) is a row the first time; the same again is
  counted, and the count goes on the record later (the next item). A refusal the operating system makes (a file the
  agent's user can't read, a packet the door's wall drops) is no row: the daemon can't see it. It can't read the
  wall's drop counter either, without privileges it doesn't take; read it as root:
  `nft list table inet trigpoint_door_wall`.
- **On the box without the broker, a networked MCP server's login is the agent's.** A server run as the agent's user
  reaches its service only through the egress proxy, and only if the service's host is on the signed allowlist; its
  login is then readable by the agent's user, whose own shell could use it past the hook. The tool broker is the way
  to give the agent networked tools whose logins it never holds: a preview in this release, installed with
  `broker/DEPLOY.md`.

- **Repeated refusals are counted, not each written.** The first refusal of a call is a row of the record; the same
  call refused again is counted in the daemon's state, and the count goes on the record later: on the run's row when
  the run ends, or, for calls with no run open, as one refused-count row at the first tool call of a later day; for
  calls tried while paused, as one refused-count row when the pause is lifted or kept. If the state is lost before
  then, those counts never reach the record.
- **Signing isn't constant-time.** Owner and approver keys sign with the disc's pure-Python Ed25519 and P-256
  (`trigpoint-disc approve`, and the lift signing the door's README shows), and the daemon's own short-lived keys
  (each phone's mailbox and envelope keys) with its pure-Python `tpcrypto`. Neither is constant-time: a process that
  can time the signing on the same machine might learn about the key. Sign owner and approver decisions on a machine
  you keep to yourself. A later version moves signing to the `cryptography` package.
- **No command prints an ask's decision.** An ask (a tool marked ask every time) is answered on the local page (phone
  approvals are not in this release); `lift show` covers a pause only.

## Licence

The code is under the Apache License 2.0 (`LICENSE`). This README and the other documents are under Creative Commons
Attribution 4.0 International (CC BY 4.0, `LICENSE-docs`). The copyright holder is named in `NOTICE`.
