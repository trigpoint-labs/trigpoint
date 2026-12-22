# Known limits (v0.1)

What this release does not do, or does only within limits. Each fact is written once: what a disc does not show is
in SPEC.md section 16; the limits of the programs are below; the parts' own documents point here.

The lock is aimed at the agent, not at whoever has root on the box. Root, the daemon's user and whoever
holds the log key can rewrite what is on that machine; only what left it (a witness's cosignature, a checkpoint
someone else holds, an export) shows that they did.

## What a passing disc does not show

[disc/SPEC.md section 16](disc/SPEC.md#16-what-this-does-not-show), copied word for word into disc/README.md under
"What this does NOT show", is the one list: what the log key alone can do, that the rows are true, that the limits
stopped what they should, the offloaded rows without their archive, that a copy is the newest, what a witness's
cosignature shows, and the rest. Read it before you rely on a result.

## Not in this release

- **Handing the instructions to the harness.** The daemon keeps the agent's signed instructions on the disc, and the
  record's seal rows fingerprint them, but v0.1 doesn't hand them to the harness: nothing in the daemon or the door
  (`trigpoint-daemon run start` included) writes them anywhere else. The owner's runner (or the owner) installs them
  where the harness reads them, such as Claude Code's managed CLAUDE.md, and again when a change to them is put in.
  So a seal records the instructions signed on the disc, not what the harness read. Delivering them to the harness
  comes next.
- **The reflection runner.** Each disc has a reflection slot and a growth log, but v0.1 has no general reflection
  runner: no program reads what the agent did and proposes changes to its instructions, so "is it getting better at
  the job?" is designed in, not shown yet. The daemon does propose two narrow things into the growth log, from what
  it sees: a job's run limits, from its observed usage once the job has finished enough runs, and additions to the
  tool list, from calls it refused. Each still needs the owner's signature before it takes effect; every other
  proposal is written by hand.
- **Approvals from a phone** (pairing a phone, the phone page and its relay): coming after the first release.
  Approvals are made with a key file or on the daemon's local page.
- **Sending checkpoints to a witness.** Nothing in the daemon, the door or the broker sends a checkpoint to a witness:
  a box's record checks as `consistent-unwitnessed` unless the owner exports it and has it cosigned by hand, with
  `trigpoint-witness` (a preview) or a witness of their choosing.
- **PREVIEW in v0.1, with no format promise:** rollover and archive discs, the sealed-run profile, `es256` and
  post-quantum (HSS) approvals, `trigpoint-witness`, and the leak probe `trigpoint-leakprobe`, a preview and not a
  full leak test (disc/README.md, "PREVIEW in v0.1"); the daemon and its box install with the door, the part of the
  daemon that holds the model key; the signed allowlist and its egress proxy (`trigpoint-egress`); and the tool
  broker (`broker/`, GitHub and Slack only).

## Limits of the disc's tools

- **Signing is pure Python, and not constant-time.** Every signature this release makes (owner and approver
  approvals, the log key's checkpoints and manifests, a witness's cosignatures) is made by the disc's own Ed25519
  and P-256 code, which a program timing it on the same machine may learn the key from (SPEC.md section 16, "That a
  key was kept from timing side channels"). Checking needs no secret, so the checker is not affected. A later
  release is to sign with the `cryptography` package where it is installed.
- **Names alike but for case.** On a case-insensitive file system, such as a Mac's default disk, a place can't keep
  two instructions files whose names differ only in case: the disc refuses it (its export fails its check) rather
  than mixing them up.
- **Witnesses: Ed25519 cosignatures only are checked.** A disc may name an ML-DSA-44 witness (type 0x06); this
  version names it in the report as a kind it does not check, and counts none of its cosignatures (SPEC.md section
  16, "Cosignatures by an ML-DSA-44 witness"). `trigpoint-witness` signs Ed25519 only.
- **The witness speaks the C2SP request, not its HTTP service.** `trigpoint-witness` checks add-checkpoint
  requests and gives the C2SP statuses, from the command line; it does not run the HTTP endpoints or the monitoring
  endpoint. Asked again for the checkpoint it holds, it returns its cosignature, where a stock witness may refuse
  409 (SPEC.md WTN-4).
- **One writer user, and root.** A place is written only by the user who owns its folder (not writable by its group
  or others). The writer lock, the empty file `.writer-lock` at the place's top, keeps writers of this library
  apart; it does not stop root, the place's owner, or a program that writes the files directly, and deleting it
  while a writer holds it lets a second writer in. It is as good as the file system's `flock` (NFS on Linux maps it
  to a POSIX lock). A drop that finds bytes some other program wrote refuses; if it had already cut another log,
  the place is half dropped until the drop is run again.
- **Archives are as private as the live disc.** An archive holds every row of the logs it archives (no instructions or
  proposal texts). Rows cannot be redacted without breaking the log's tree.
- **Size and speed at a full disc.** A disc holds at most 100,000 members (MEM-7). At 80,000 members memory stays
  under about 250 MB, but time does not: every sign reads and hashes every member, and a fresh process checks every
  log-key line in pure-Python Ed25519 (about 1.4 ms each). On the reference machine a sign in a fresh process took
  about 160 s on the full disc (15 s in a process that signed before), commit_offloaded about 147 s and the drop
  about 70 s. SPEC.md section 14.2 lists every size bound (a row at most 1 MiB, among them).
- **The leak probe is a preview, not a full leak test.** It reports what it could reach from where it ran; *walled*
  is not a proof that nothing leaks (SPEC.md section 16, "The leak probe's own limits").
- **This checker's conformance** is shown by its tests and the Go interop, not proved; a second independent checker
  is the better test.

## The daemon and the door (`daemon/`, `door/`, preview)

From daemon/README.md, daemon/DEPLOY.md, daemon/DAEMON_SPEC_V01.md and door/README.md. The door is the
`trigpoint-door` command (the `trigpoint_door` package), with its config in `/etc/trigpoint-door` and its state in
`/var/lib/trigpoint-door` in the box install.
The box install is the door's README, ["Install on a fresh Ubuntu 24.04 box, beside the
daemon"](door/README.md#install-on-a-fresh-ubuntu-2404-box-beside-the-daemon), then broker/DEPLOY.md, "Install, in
order", for the broker: previews, to run on a test box first. What the agent can reach on the box is its model, the
daemon and the hosts on its signed allowlist ("The allowlist", below); who puts its instructions where the harness
reads them is the first item of "Not in this release", above.

- **Linux only.** The daemon and the door run on Linux (Ubuntu 24.04 is the system they are tested on). On a Mac,
  run them in a Linux VM with `mac/trigpoint-vm` (README.md, "On a Mac").
- **The door's request fingerprints are short, and the tool one covers names only.** For each model call the door's
  record keeps the first 16 hex digits (64 bits) of the SHA-256 of each system block, and of the sorted list of tool
  names; its seal and code fingerprints are cut the same way. They show that something changed between calls, not
  what: they are not commitments strong enough to stand against someone choosing a collision on purpose, and a tool
  whose schema changes under the same name keeps the same fingerprint. Full-length digests over the full tool
  definitions come after the first release.
- **Asks.** A tool marked "ask every time" in the signed tool list is held until the owner allows it, once, on the
  daemon's local page or with an approval signed elsewhere with an approver key file (recorded with
  `trigpoint-daemon owner-approval`); with no answer it is refused.
- **The local page approves only after its passkey is an approver.** Before the page can approve anything, the
  owner adds the page's passkey as an approver with the owner key
  ([daemon/README.md](daemon/README.md#adding-an-approver), "Adding an approver").

- **It holds the log key on the agent's machine.** It never holds an owner key, but whoever runs as root or as the
  daemon's user can write the place, sign with the log key and stop the daemon. The agent's user is kept out by OS
  users and file modes (DEPLOY.md), not by anything the disc can show.
- **Model spend is limited only where the door is installed.** The door, the part of the daemon that holds the model
  key, asks the daemon before each call; an agent that can reach a model without it is not limited (the door's wall
  in `door/deploy/` keeps the agent's user off the network but for the hosts on its signed allowlist, through the
  egress proxy: an allowlist that signs a model's API host lets a key the agent got elsewhere reach that model round
  the door, and the daemon warns of such an entry on every surface, from a list of model APIs that is a best effort
  and can't be complete: a host it doesn't name may be a model's API too). Each call in flight reserves part of the day's limit until
  its cost is known: the larger of the signed `call_hold_cents` (US$0.05 by default) and the 95th percentile of
  what the job's last 50 calls cost. So calls sent together can pass a spend limit only by what they cost past their
  holds, and the door's own cap on calls in flight bounds how many there are (DAEMON_SPEC D10).
- **Rows are bounded.** Each distinct refusal is a row on the record the first time, whoever refused it (the hook,
  the door, the daemon itself, or the broker where it's installed), and every model call the door makes is a row with
  its cost; the same refusal again is counted, not written again. A run's repeats, and refused calls past 50 in a
  run, reach the record as a count on the run's row when it ends, or as a `refused-count` row at the first tool call
  of a later day when no run was open. While the agent is paused, each distinct call it tries is a row, up to 50 a
  pause; the rest are counted, and the count is one row when the pause is lifted or kept. Until then a count is in
  the daemon's state only: if that state is lost first, the count never reaches the record (DAEMON_SPEC_V01.md D5
  and D17).
  The paused count is saved every 25th count, and one report from the broker's forwarder can count many refusals at
  once (up to a million), so a daemon that crashes during a pause can lose more than 24 of them. One such report is
  also one tool call on its run's row, which can then show more refused calls than tool calls.
  The door's refusals reach the daemon in batches (64 at most, from the door): in a longer batch, entries past about
  10,000 aren't counted.
- **A refusal the operating system makes isn't a row.** A file the agent's user can't read, or a packet a wall drops,
  leaves nothing on the record: the daemon can't see it. The walls count their drops where root can read them:
  `nft list table inet trigpoint_door_wall` for the door's wall, and `nft list counter inet trigpoint agent_refused`
  for the broker's. So a program of the agent's that ignores the proxy variables (and connects straight to a host)
  fails, and is no row; only what reaches the egress proxy is.
- **Tool-call approvals cover MCP tools only.** With the broker in front of the agent's MCP servers, the signed tool
  list and its "ask every time" approvals work for harnesses that use MCP tools (run with Hermes, Claude Code,
  LangGraph, the OpenAI Agents SDK and Strands), for the services the broker serves (GitHub and Slack). Without the
  broker they work only on Claude Code, through its managed settings and hook, which root owns; a networked MCP server
  run as the agent's user reaches its service only through the egress proxy, if its host is on the signed
  allowlist, and then its login is the agent's to read. Either way they cover MCP
  tool calls only, not the harness's built-in tools (a shell, web fetch), which stay under the harness's own permissions
  (D17).
- **Calls that pay on GitHub.** Behind the broker, GitHub's calls that pay (Copilot's tools, or a call naming Copilot
  as a reviewer or an assignee) are refused. A GitHub server the hook judges itself, without the broker, can't tell
  them apart, and billed Copilot reviews started by a repo's rulesets are invisible to both: turn automatic Copilot
  review and assignment off where the agent may write.
- **Signing a lift means running a short script.** `trigpoint-daemon lift show` writes the open lift's decision,
  but `trigpoint-disc approve` doesn't sign lifts: with a key file, you sign it with a few lines of Python (AGENTS.md
  step 7's `sign_lift.py`, or the snippet in the door's README), or on the daemon's local page.
- **There is no command that exports a running daemon's disc.** To check a live place, stop the daemon first, or
  use Export on the local page's Record page.
- **Spend is counted from the config's prices.** The Anthropic API reports tokens, not money: the door prices each
  call from the prices in its config (the door's example config, `door/deploy/config.example.json`, carries the
  example model's published prices, US$2 in and US$10 out per million tokens). Without prices, or for a reply that
  reports no usage, a call counts as at least the config's flat amount, `missing_usage_usd` (US$0.05 by default),
  which may be more or less than it cost. The door counts cache reads and writes at the input price: with the example
  model's prices, cache writes are counted about 20% under their cost and cache hits well over. OpenRouter, an
  OpenAI-shaped route (the door's README, step 4b), reports each call's cost, and the door counts that.
- **The door process isn't marked non-dumpable.** Its unit turns core files off, but the door doesn't yet mark
  itself not dumpable, as the daemon does; its memory holds the model key.
- **The door's own probe calls.** A model record with a probe set (`brain.probes`, in the owner's config; the install
  sets none) has the door send the probes itself, with the model's key. Those calls aren't asked of the daemon, count
  against no cap and aren't rows on the record; the door's own log has each run.
- **The door's wall is checked at each start, not between starts.** The wall, the daemon and the door each check the
  wall's rules before they start, so a rule changed by root while they run is seen at their next start, not before.
  The wall's unit loads after any other ruleset loader; don't enable Ubuntu's stock `nftables.service` for it (the
  door's README says why).
- **The wall's check names the users `agent` and `trigpoint-egress`.** The wall's, the daemon's, the door's and the
  egress proxy's units run `agent-wall-check` with no user named, so it checks the rules for the users `agent` and
  `trigpoint-egress`. If your agent's user has another name, nothing starts until you add that name to each unit's
  `agent-wall-check` line (its first argument), as well as to `agent-wall.nft`: it fails closed.
- **The door's wall comes down at shutdown.** Without the broker, during a shutdown a process of the agent's user
  that ignores SIGTERM could be outside the wall for a short time, until it is killed, if the network is still up.
- **The agent's name lookups leave the box without the broker.** The door's wall drops the agent's own packets, but
  a name the agent asks the system's resolver for is looked up for it by systemd-resolved, so its DNS query still
  goes out.
- **One daemon serves one agent**, and sends one push a day per agent; there is no digest across agents. A standby
  approver lifts only a minute's burst of tool calls and runs on the daemon's machine (D22).
- **A run's outcome, as the daemon judges it,** rests partly on the agent unit's own exit, which a process running as
  the agent's user could forge where neither Yama's ptrace scope nor the AppArmor profile is in force (DEPLOY.md's full
  box install).
- **Not built:** the Mac signing box (Secure Enclave) and the notarised Mac helper (DAEMON_SPEC_V01.md section 3).

## The allowlist (`daemon/`, preview)

From daemon/README.md ("The allowlist"), daemon/ALLOWLIST_DESIGN.md and DAEMON_SPEC_V01.md D24: the `net` cap, the
egress proxy `trigpoint-egress` on 788, and `trigpoint-daemon allowlist`.

- **Where, when and how much, never what.** The proxy doesn't decrypt TLS. A connection's row has its host, port,
  address, start, end and bytes each way, never a path, a request or an answer. The bytes counted are the TLS stream's,
  its handshake included.
- **After the handshake starts, the stream carries anything.** The proxy checks the request (CONNECT to a signed host
  and port) and the first TLS record (a ClientHello naming that host), and nothing after. From there the connection
  to the signed host and port carries whatever bytes the agent sends, TLS or not, within the byte limits.
- **Data can leave through a host on the list.** The allowlist bounds where the agent's connections go, not what they
  carry: an agent can post anything it has to a signed API (a message, a post, a field of a request). Per-host byte
  limits (`up_bytes_day`) bound how much, and the record shows each connection after. A secret the agent has (an API
  key, a wallet's signing key) can leave in a few bytes, under any limit: keep such keys out of the agent's user. A
  signer that keeps them outside the agent, as the broker keeps GitHub's and Slack's logins, is planned after this release.
- **Domain fronting.** The proxy checks the TLS SNI against the host asked for, but can't see the HTTP Host inside the
  encrypted stream. A server that serves many sites on one address (a CDN) may route a request by that inner Host to a
  site the owner never signed. Some CDNs refuse a Host that differs from the SNI; not all do. A ClientHello that
  hides the name it asks for (Encrypted Client Hello, or the older ESNI) is refused, but a signed host behind a shared
  CDN can still front for others on that CDN in ways the proxy can't see: sign the narrowest name you can (the
  service's own API host, never a CDN's or a shared platform's name).
- **Programs that ignore the proxy variables fail.** `egress.env` sets `HTTPS_PROXY` and its kin in both letter cases,
  and `NODE_USE_ENV_PROXY=1`. Those that honour them, as the tests show: curl, Python's `urllib`, `requests` and
  `httpx`, and Claude Code. Node's own `fetch` honours them only with `NODE_USE_ENV_PROXY=1`, from Node 22.21.0 and
  24.0.0; an older Node (20 among them) ignores them, so a Node agent there needs an agent that reads them, such as
  undici's `EnvHttpProxyAgent`, or it can't reach the signed hosts. A program that ignores them (an older Node's
  fetch, Python's `aiohttp` without `trust_env=True`, a database driver, a raw socket) connects directly, and the wall
  drops it. It fails closed, and is no row. Hermes's `TELEGRAM_PROXY` and `DISCORD_PROXY` replace `HTTPS_PROXY` when set: leave them unset.
- **TLS only: plain HTTP isn't supported in this release.** The proxy takes CONNECT and nothing else: a plain HTTP request
  (`http://`, `ws://`) is refused and is a row, and an entry with `http` can't be signed. A CONNECT whose first bytes
  aren't a TLS ClientHello is refused, so raw TCP (a chain node's own peer protocol, a database's wire protocol) can't
  start a connection; nor can UDP (QUIC, the agent's own DNS). No inbound connection reaches the agent: a webhook
  can't, so a Telegram bot here uses long polling.
- **An import's lines are suggestions.** `allowlist import` reads files the agent can usually write (its config, its
  code, a project folder shared with a Mac's VM) and the hosts it tried, so any line may be one the agent planted.
  None starts ticked; the owner reads each line and ticks it (one button ticks every line from a file). Only a host
  the owner types starts ticked. A host on the list is one the owner chose, whatever file suggested it.
- **No wildcards.** Each entry names one host and one port; a `*.example.com` can't be signed (shared domains let
  anyone put a host under them, and the daemon carries no public suffix list).
- **No learn mode.** A host the agent needs is found by running it: each unsigned host it tries is refused, before its
  name is looked up or a byte is sent, and listed on the local page and by `allowlist import --from-record`. An agent
  that reaches a host only after another answers finds it one run later.
- **Requests aren't counted inside TLS.** `conns_day` counts connections; one connection can carry many requests.
- **An ask is per connection.** A host marked `ask` asks the owner for each new connection; a client that keeps its
  connection open asks once for every request on it.
- **The proxy's own name lookups.** The proxy resolves signed names through the box's resolver: a name it looks up
  leaves the box as a DNS query, as any lookup does. It never looks up a name that isn't on the list.
- **Connections in flight when the proxy stops, or that end in a fault.** A proxy stopped or restarted (SIGTERM, as
  `systemctl stop` and `restart` send) cuts each connection relaying and tells the daemon what moved on it (never less:
  it counts bytes as it sends them), and refuses one still being set up (`refused: egress-stopping`), then sends the
  closes it kept from earlier and the refusals it was still to send, within 2 seconds in all; a row cut so ends `cut:
  egress stopped`. It exits straight after, so a close or refusal it couldn't tell in those 2 seconds (the daemon slow
  or down) is lost with it (a refusal lost so leaves no row: it had no lease to count), and is counted as a proxy killed
  outright (SIGKILL, a crash) counts every open connection: no word of how many bytes moved, the daemon counts the whole
  of each lease it gave (at most 1 MB up and 16 MB down a connection) when the proxy starts again, or when a lease runs
  out unanswered. A connection that ends in a fault in the proxy is an `error` row at once, with what the proxy's meter
  measured moving (its counters outlive the fault); a close that can't vouch for its counts counts the whole of its
  leases. A close the daemon can't take (it is stopped or restarting) is kept by the proxy and sent when it answers
  again; past 1,024 kept, or if the proxy stops first, the daemon closes the connection 150 s after its lease ran out
  with no word (`cut: lease ran out with no word from the proxy`, its whole lease counted), counting that time only
  while the daemon runs (each connection gets the 150 s once more, the first time the daemon starts after its lease
  ended, and never again, so restarts can't hold the backstop off). A close that comes later is a `net-late-close` row
  on the same connection; a refund follows only counts the proxy measured, bringing today's counts down to them (never
  raised, the same day only), and a refusal closed late is a refusal (a `net-refused` row), its lease refunded to
  nothing.
- **An unreadable allowlist state fails closed.** If the daemon can't read its `net.json`, it refuses every
  connection (`state-unreadable`) and leaves the file as it is, until the owner mends it, moves it aside or resets it
  (`allowlist reset-state`). The refusals meanwhile are counted in memory and written as one `net-unreadable` row when
  the state is back or the daemon stops; a daemon killed outright meanwhile loses that count (its first 50 refusals
  are rows already). Moved aside or reset, the day's counts start from nothing, and a `net-counts-restarted` row says
  so and why, with how many connections the proxy still had; so does a start with no `net.json` that isn't the
  first. A connection opened before is still ended on the record, as a `net-orphan-close` row with what the proxy
  measured; its start was counted in the state that is gone, so today's connection count doesn't have it.
- **A network's own NAT64 prefix can't be listed.** The proxy and both walls refuse the well-known NAT64 prefixes
  (`64:ff9b::/96`, `64:ff9b:1::/48`), but a network that synthesises IPv6 addresses under its own prefix (RFC 6052)
  isn't known to them: on such a network, a signed name whose only address is that prefix and a private IPv4 address
  would be connected to.
- **The record of a flood is a count.** Distinct refusals past 50 in a run (or a day with no run) and allowed
  connections past `rows_per_min` in a minute are counted, not each written: the record shows each as part of a count.
  A connection whose start was counted and that stays open an hour is a row then, and each hour after, and when it
  ends.
- **One agent to a box**, as the broker; the proxy serves the agent's user alone, known by the wall's mark on its
  packets (`net.ipv4.tcp_fwmark_accept`).
- **The allowlist's install lines have run on one box.** They ran on a fresh Ubuntu 24.04 LXD container, systemd 255
  without `+BPF_FRAMEWORK`, on 21 Dec 2026, as the candidate stood that day, before two later fixes (the broker unit's
  one `SocketBindAllow=` line a port, and the egress proxy's drain when it stops): the door's README, steps 1 to 4c,
  then broker/DEPLOY.md's "Install, in order", steps 1 to 13, step 10 with the agent's pass but no real logins, with
  real HTTPS to signed hosts and unsigned hosts refused. Step 14, the leak checks, which need real logins or a reboot,
  wasn't run. No box with systemd built `+BPF_FRAMEWORK` has run them. Before it, the proxy, the daemon's judge, the
  import and the page ran on the bench, against fake hosts on the loopback and real clients (curl, Python, Node, Claude
  Code's WebFetch), and both walls' rows loaded in a network namespace of their own; the door-only upgrade ran in a
  scratch root with a stand-in for systemd. The Mac VM's allowlist steps are written and checked against the docs, not
  yet run on a Mac; its install without them was run on one Apple Silicon Mac (README.md, "On a Mac").

## On a Mac (`mac/`, preview)

From README.md, "On a Mac": the box install in an Ubuntu 24.04 VM, made with Lima. It was run on one Apple Silicon
Mac, before the allowlist's steps were added.

- **The VM is what holds the agent apart from the Mac.** Lima and Apple's Virtualization framework keep it there,
  and this release doesn't review them; a flaw in them, or in macOS, is outside what it covers.
- **Your Mac's user is root in the VM.** Lima's user in the VM (`lima`) has sudo without a password, and any program
  that runs as you on the Mac can use it (`limactl shell`). The lock is aimed at the agent, not at the Mac.
- **Port 781 listens on every address of the Mac.** macOS lets a user who isn't root listen on a port under 1024
  only on every address at once, so Lima does, and closes each connection that doesn't come from the Mac itself.
  While the VM is stopped, any program of yours on the Mac can take port 781 and answer at `http://localhost:781`,
  the local page's own address. The agent, in the VM, can't.
- **Lima's own ports on the Mac's loopback.** Besides 781, Lima's host agent listens on `127.0.0.1` on ports it
  picks free at each start: the VM's ssh port (TCP; `limactl list` shows it), and its host resolver's (TCP and UDP),
  the DNS server that looks names up for the VM with the Mac's own resolver (Lima's log, `~/.lima/NAME/ha.stderr.log`,
  names them: `Start tcp DNS listening on`). Any program of yours on the Mac can reach them, as it can the Mac's own
  resolver; nothing on another machine can. In the VM, the wall refuses the agent's own DNS packets (the checks'
  `wall-dns`). The Mac test accepts these ports and fails on any other.
- **The agent can read Lima's setup disc** (`/mnt/lima-cidata` in the VM): Lima's public ssh key and the VM's
  settings, nothing from your folders.
- **`--project` shares a folder both ways.** What the agent can change there is what the folder's own permissions
  let a user of the VM change; anything it writes there that you later run on the Mac (a script, a git hook, a build
  file) runs outside the VM.
- **`trigpoint-vm shell` is the agent's user, not its unit.** Without the broker it is the door's README's step 5,
  in a terminal: the same user and the same wall. With the broker, runs belong in `agent.service`, which the owner's
  runner starts; the shell has the wall but not the unit's other walls.
- **The wall drops the agent's own packets, not those of services that send for it.** Without the broker, a name the agent asks
  the system's resolver for is still looked up for it, by systemd-resolved, as its own user (daemon/DEPLOY.md,
  "The agent's side", says what the agent's unit closes). The checks report it as a note.
- **The VM's clock.** Lima's plain mode doesn't set the VM's clock from the Mac; after the Mac sleeps, the VM's clock
  can be behind until its own time sync steps it, and the runner's verdict needs a clock that doesn't step during a run.
- **It doesn't upgrade.** `up` again carries on an install that stopped, and changes nothing done. A step that failed
  partway may not run again cleanly: `destroy`, then `up`. A new release means a new VM, and a new record: export the
  record first (Export, on the local page's Record page).
- **Pinned.** Ubuntu's cloud image of 13 Dec 2026, by digest; Lima 2.0.0 or later. Claude Code comes from npm, with
  Ubuntu's own Node.js: if a newer Claude Code needs a newer Node.js, `up` stops at that step and says so.

## The tool broker (`broker/`, preview)

From broker/README.md and broker/DEPLOY.md; broker/KNOWN_LIMITS.md has the whole list.

- **GitHub's server is pinned for amd64 only, for now.** `broker/pins/github-mcp-server.json` records the sha256 of
  its linux/amd64 build, so broker/DEPLOY.md's step 2 can't be done as recorded on an arm64 box (a Mac's VM, say).
- **GitHub and Slack only.** It runs those two services' MCP servers. GitHub's server is served in part: 46 of its
  151 tools (its default toolsets), of which the agent may be listed 44 (the two whose every call pays are refused);
  the rest are hidden and refused.
- **Logins stay out of the servers.** Each server gets a stand-in, and the broker's forwarder adds the login on the
  way out. The forwarder accepts a connection before it knows who made it: a connection from the agent's user is
  accepted and closed, with nothing read and nothing sent on; the first such attempt is a row on the record, and
  repeats are counted on the record (DAEMON_SPEC_V01.md D5).
- **What a service sends back, the server reads.** The forwarder masks the login's listed forms in an answer (raw,
  base64 and base64url, URL-encoded, its first 12 characters); a login a service echoes in any other form reaches
  the server, and from it the agent.
- **The backstop catches whole logins only.** On what the agent gets, it looks for the same listed forms, by exact
  match, and nothing else.
- **Redirects to another host aren't followed.** `get_job_logs` (GitHub answers it with a redirect to its log
  storage), and any download GitHub redirects elsewhere, fail.
- **Uploads.** A request sent without a Content-Length (a chunked upload) is refused, and so is one over 32 MB.
- **GitHub's server runs in its GitHub Enterprise layout**: `search_issues` takes GitHub's search syntax, not plain
  words, and `pull_request_review_write` takes no `resolutionReason`.
- **A GitHub App login needs `openssl`, and GitHub reachable.** The broker makes the App's hour-long tokens itself,
  with the `openssl` command; until one is made, the server's calls fail.
- **A waiting call keeps its place.** A request holds its place in the broker's 256 MB request budget for the whole
  call, an ask's wait included, and a request waiting for room in that budget gets no keep-alive meanwhile. The
  broker and its servers share the unit's 2 GB.
- **Request ids across a restart.** The daemon keeps its answer to a check by its request id for half an hour, and
  for at most the last 1,000 ids; past either, or if its state was lost, the same check asked again is judged as new:
  two rows for one call, counted twice in the limits (one more, never one less).
- **Cross-repo reads it can't judge.** A read is judged at the repo it names, but GitHub keeps a repo's objects with
  its fork network's: a commit or ref only in another repo of the network can be read through `get_commit` or
  `get_file_contents` naming this repo. `issue_read` and `pull_request_read` can return details of issues, pull
  requests and forks in other repos.
- **What a service returns can say anything to the agent.** What the agent then asks for is judged like any call.
- **Pins.** Slack's connector pins the Python interpreter's file only, so a Python update stops its pin matching
  until the owner pins again; `pin` takes the config's `account` as the owner's word.
- **The wall** covers only the users and units it names, and there is one agent to a box.
