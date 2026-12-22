# trigpoint-door

**Is it still the agent you signed off on, and is it getting better at the job?** Trigpoint is for anyone who has to
rely on an agent: they can check what it did, which limits stopped it and what changed, without taking the operator's word
or ours. This release answers the first half, with the lock and the witness. "Getting better" is designed in and not
shown yet.

The door is the part of the daemon that holds the model key. It runs beside the Trigpoint daemon, as its own process
and OS user, from this repository, and sits between the agent's harness (Claude Code, or any client of the Anthropic
or OpenAI APIs) and the model. It is the lock on the agent's model calls:

- **It holds the model's API key, so the agent never does.** The door runs as its own OS user, which alone can read
  the key. The harness gets a pass that works only at the door.
- **It enforces the spend caps and the model list you signed.** Before each call it asks the Trigpoint daemon, which
  holds the limits signed with your owner key (the day's and the month's spend, calls, reply size, each job's
  models). A call outside them is refused and never reaches the model. If the daemon can't be asked, no call goes
  out.
- **It records every call it makes with its keys.** Each call goes into the door's own chained log, and is a row on
  the daemon's record with its model, its job and what it cost (the door's own probe calls aside: its limits, below). Every call the door refused, and every call a limit
  stopped, is a row there too: the first of each, with the same refusal again counted rather than written again.
  Anyone can check that record.

The lock is aimed at the agent, not at whoever has root on the box.

The install below, the door beside the daemon on one box without the tool broker, is a preview: run it on a test box
first. Its allowlist lines (the egress proxy, step 4c, and its user and rows in the wall) have run on one box (21 Dec
2026, a fresh Ubuntu 24.04 LXD container, systemd 255 without `+BPF_FRAMEWORK`), as the candidate stood that day, before
two later fixes; KNOWN_LIMITS.md, "The allowlist", says what that run covered.

## Its limits

- **Root.** Whoever has root on the box can read the key, change the door, its config or its log. The lock is for
  the agent's OS user, which can't.
- **Only calls through the door.** The door sees and limits the calls that go through it. The wall in `deploy/` keeps
  the agent's user off the network but for the door, the daemon's agent port and the allowlist's egress proxy, which
  reaches only the hosts the owner signed, so the door is its only way to a model; without the wall, an agent that
  found a key somewhere else could call a model directly. A list that signs a model's own API host goes round the door
  for that host: the daemon warns of one.
- **What it limits.** It limits what a compromised agent can reach (its model, within your limits) and records what
  it tried. It doesn't judge what the model says, or what the agent does with the answers.
- **The record.** The daemon's record (the disc) holds a row for each call the door made (its model, job and cost,
  never what was asked or answered) and each refusal, the door's own included; the door tells the daemon of its
  refusals a batch a second, as a kind and a digest, so nothing the agent wrote reaches the record. The door's own log
  holds each call's details; it stays on the box, readable by the door's user only. While the daemon can't be
  reached, the door keeps up to 256 different refusals to tell it, and counts the rest as lost; a door that stops
  before it has told them loses them.
- **Spend held for calls in flight.** Each call in flight holds at least US$0.05 of the day's limit until its cost is
  known (`call_hold_cents` in the signed limits), or what the job's recent calls cost, if that is more, so a call is
  refused once what was spent plus that hold would pass the limit.
- **Prices.** The Anthropic API reports tokens, not money. `deploy/config.example.json` carries Anthropic's published
  prices for the example model below (`price_in_per_mtok`, `price_out_per_mtok` in the agent's `envelope`, with the
  date they were read); change them with the model. Cache reads and writes are counted at the input price. Without
  prices, each call counts as at least a flat US$0.05, which may be more or less than it really cost.
- **The sensor.** The door also reads the agent's calls for signs of a stuck run (the same failing call again and
  again, no progress). It is heuristic: in `"mode": "pause"` it can pause a healthy agent or miss a stuck one. The
  install below runs it in `"mode": "watch"`, where it only writes what it would have done; the daemon's limits
  refuse calls whatever the mode.
- **Its own probe calls.** A model record with a probe set (`brain.probes`, in the owner's config; the install sets
  none) has the door send the probes itself, with the model's key. Those calls aren't asked of the daemon, count
  against no cap and aren't rows on the record; the door's own log has each run (`probe_baseline`, `probe_run`).
- **The wall is checked at each start, not between starts.** The wall's unit loads after any other ruleset loader,
  and the wall, the daemon and the door each check its rules before they start (`deploy/agent-wall-check`). A rule
  changed by root while they run is seen at their next start, not before.
- **Its log only grows.** Nothing rotates or trims it.
- **Core files.** The door's memory holds the model's key. Its unit turns core files off (`LimitCORE=0`), but the
  door doesn't yet mark itself not dumpable, as the daemon does.
- **A harness update** looks like a new caller: run `seat-reset` after one (below).
- Python 3.11 or later, standard library only. Every test here runs against a scripted model: no real model is
  called.

## Install on a fresh Ubuntu 24.04 box, beside the daemon

You need root on the box, and your own machine for the owner key. The box gets five users: `trigpoint` (the daemon),
`door` (the door, which holds the model's key), `agent` (the agent's harness), `trigpoint-egress` (the allowlist's
egress proxy) and root. The ports, all on 127.0.0.1 and all under 1024: 781 the daemon's local page, 782 the daemon's
agent port, 784 the door, 788 the egress proxy. With the tool broker there are four more, which exist only with it:
783 the broker, 785 its own egress proxy (for its forwarders), 786 and 787 its login forwarders (GitHub's and Slack's).

What the agent can reach, once this is done: its model through the door, the daemon's agent port, and the outside
hosts on its signed allowlist, through the egress proxy (step 4c). The list starts empty: until you sign one, no other
website, API, chain or service, and its own DNS packets get no answer (a name it asks the system's resolver for is
still looked up for it: the root KNOWN_LIMITS.md says so). `trigpoint-daemon allowlist import` proposes the list from
the agent's own setup (its harness's config, its MCP servers), and you sign it once; a host the agent tries later that
isn't on it is refused, before anything is sent, and shown to you on the local page to add with one signature. Every
connection is on the record: where, when and how much, never what (the proxy doesn't decrypt). With the broker the
agent reaches GitHub and Slack too, through their MCP servers.

The daemon keeps the agent's signed instructions (`MAP.md` in step 2) on the disc, and the record's seal rows
fingerprint them, but nothing here hands them to the harness. Your runner (or you) installs them where the harness
reads them: for Claude Code, its managed CLAUDE.md (`/etc/claude-code/CLAUDE.md` on Linux, as root). So a seal
records the instructions signed on the disc, not what the harness read. Delivering them to the harness comes next.

If you'll add the tool broker, do this install first, then follow `broker/DEPLOY.md`: it replaces this install's daemon unit and wall with its own.

**1. Packages, users and the code**, as root on the box:

```sh
apt-get update && apt-get install -y python3 git nftables curl nodejs npm
useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin trigpoint
useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin door
useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin trigpoint-egress
useradd --create-home --shell /bin/bash agent
git clone https://github.com/trigpoint-labs/trigpoint.git /opt/trigpoint
install -d -m 0755 /opt/trigpoint-door && ln -sfn /opt/trigpoint/door /opt/trigpoint-door/src
ln -sfn /opt/trigpoint/disc /opt/trigpoint-disc
ln -sfn /opt/trigpoint/daemon /opt/trigpoint-daemon
chown -R root:root /opt/trigpoint /opt/trigpoint-door; chmod -R go-w /opt/trigpoint /opt/trigpoint-door
```

The release holds the door in its `door/` folder, so one clone is enough: the door has no repository of its own.
With the broker, daemon/DEPLOY.md checks `door/` against the pin of its tree id (`daemon/deploy/trigpoint-door.pin.json`).

**2. The disc and its keys, on your own machine** (with the same `trigpoint` repository cloned there). The owner key
stays there; only the place (the disc, unpacked) and its log key go to the box. The caps are the limits you sign:
here US$2 a day, US$50 a month, 1,000 calls a day. Edit them before you sign. The day's spend is counted from the
prices in the door's config (step 4); without prices, each call counts as a flat US$0.05, which may be more or less
than it cost. The disc's format calls the model `brain` and the instructions `papers`, so the commands below say
`--brain` and `--paper`.

```sh
export PATH="$HOME/trigpoint/disc/bin:$PATH"     # where you cloned the trigpoint repository
mkdir my-agent && cd my-agent
trigpoint-disc keygen keys --disc my-agent
printf 'Claude Code, installed by root\n' > harness.txt
printf 'The model the door allows\n' > brain.txt
printf '# What this agent may do\nRead and write in its work folder.\n' > MAP.md
printf '{"day_cents": 200, "month_cents": 5000, "reply_tokens": 32000, "day_calls": 1000, "jobs": {}}\n' > caps.json
printf '{"trigger": {"rows": 2000, "runs": 20, "notable": 5}, "min_gap_s": 3600, "max_gap_s": 604800, "budget": {"usd_cents": 50}, "lands_in": "growth"}\n' > reflection.json
trigpoint-disc init place --disc my-agent --owner-key keys/owner.key --log-key keys/log.key --caps caps.json \
    --reflection reflection.json --harness claude-code=harness.txt --brain model=brain.txt --paper MAP.md=MAP.md
trigpoint-verify --quiet place --owner keys/owner.vkey
```

The last line checks the place against your owner key's public half, and prints:

```text
result: consistent-unwitnessed
```

Without `--owner` it says `unanchored`: it then takes the root key from the disc itself, on first sight. The daemon's
README says what each file is. Copy `place`, `keys/log.key` and `keys/owner.vkey` (the public half) to the box (for
example to `/root/`), never `keys/owner.key`.

**3. The wall and the daemon**, as root on the box:

```sh
install -d -m 0755 -o root -g root /srv/trigpoint-daemon
cp -aT /root/place /srv/trigpoint-daemon/place
chown -R trigpoint:trigpoint /srv/trigpoint-daemon/place; chmod 0700 /srv/trigpoint-daemon/place
install -m 0400 -o trigpoint -g trigpoint /root/log.key /srv/trigpoint-daemon/log.key; shred -u /root/log.key
install -d -m 0700 -o trigpoint -g trigpoint /srv/trigpoint-daemon/state
install -d -m 0755 /etc/trigpoint-door
install -m 0644 /opt/trigpoint-door/src/deploy/agent-wall.nft /etc/trigpoint-door/agent-wall.nft
install -m 0644 /opt/trigpoint-door/src/deploy/trigpoint-door-wall.service /etc/systemd/system/
install -m 0644 /opt/trigpoint-door/src/deploy/trigpoint-daemon.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable trigpoint-door-wall trigpoint-daemon
systemctl restart trigpoint-door-wall trigpoint-daemon
```

`deploy/trigpoint-daemon.service` here is the daemon's own unit with one change: it runs behind the door's wall
instead of the tool broker's, for a box without the broker. The wall's unit loads after any other ruleset loader
(`nftables.service`, `ufw.service`, `netfilter-persistent.service`), so a `flush ruleset` of theirs at boot never
wipes it; don't enable Ubuntu's stock `nftables.service` for it. The wall, the daemon, the door and the egress proxy
each check the wall's rules before they start (`deploy/agent-wall-check`), and none starts without them. The wall
lets the agent's user reach 782, 784 and 788 only, and the egress proxy's user the resolver, the daemon's agent port
and public addresses over TCP (`deploy/agent-wall.nft` says each row). Where the broker is installed, its own install
(`broker/DEPLOY.md`) replaces this unit and this wall.

The wall's check names the users `agent` and `trigpoint-egress`: `agent-wall.nft` names them, and the four units'
`agent-wall-check` lines (in `trigpoint-door-wall.service`, `trigpoint-daemon.service`, `trigpoint-door.service` and
`trigpoint-egress.service`) name no user, so they check the rules for those two. If your agent's user has another
name, put that name in `agent-wall.nft` and as the first argument of `agent-wall-check` on each of those four lines
(the egress proxy's user is the second), before the units start: until you do, nothing starts (the check fails
closed).

**4. The door**, as root on the box. The model's key goes in at a hidden prompt, on a line of its own (never pasted
with the lines after it):

```sh
install -m 0400 -o door -g door /srv/trigpoint-daemon/state/door.token /etc/trigpoint-door/daemon.token
install -d -m 0700 -o door -g door /var/lib/trigpoint-door
install -m 0600 -o door -g door /dev/null /var/lib/trigpoint-door/anthropic.key
```

```sh
(IFS= read -rs -p 'model key: ' k || [ -n "$k" ]; printf '%s' "$k" > /var/lib/trigpoint-door/anthropic.key; unset k)
```

The line reads one line: a key piped from a file (`< FILE`) must be that file's only line, and it may end without a
newline.

Then the agent's pass, made here and kept where only root and the agent's group can read it; the door keeps only its
sha256. Set `AGENT` to the agent's name and `MODEL` to the model the agent may use:

```sh
AGENT=my-agent MODEL=claude-sonnet-5-5
install -d -m 0750 -o root -g agent /etc/trigpoint/agent
p=$(python3 -c 'import secrets; print("dp_" + secrets.token_urlsafe(32))')
install -m 0640 -o root -g agent /dev/null /etc/trigpoint/agent/door.env
printf 'ANTHROPIC_BASE_URL=http://127.0.0.1:784/a/%s/main\nANTHROPIC_API_KEY=%s\n' "$AGENT" "$p" > /etc/trigpoint/agent/door.env
h=$(printf '%s' "$p" | sha256sum | cut -d' ' -f1); unset p
install -m 0640 -o root -g door /opt/trigpoint-door/src/deploy/config.example.json /etc/trigpoint-door/config.json
sed -i "s|SHA256-OF-THE-DOOR-PASS|$h|; s|\"AGENT\"|\"$AGENT\"|; s|MODEL-ID|$MODEL|" /etc/trigpoint-door/config.json
install -m 0644 /opt/trigpoint-door/src/deploy/trigpoint-door.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable trigpoint-door
systemctl restart trigpoint-door
```

**4b. With OpenRouter instead of Anthropic** (skip this with an Anthropic key). Put OpenRouter's key in at the key
step above, and set `MODEL` to OpenRouter's name for the model (for example `anthropic/claude-haiku-5.5`, the one our
test box used). Then point both of the door's upstreams at OpenRouter, add the OpenAI-shaped lines to door.env, and
restart the door:

```sh
python3 -I -c '
import json
p = "/etc/trigpoint-door/config.json"
c = json.load(open(p))
up = {"base": "https://openrouter.ai/api/v1", "key_file": "/var/lib/trigpoint-door/anthropic.key", "auth": "bearer"}
c["upstreams"] = {"openai": dict(up), "anthropic": dict(up)}
json.dump(c, open(p, "w"), indent=1)
'
(. /etc/trigpoint/agent/door.env; printf 'OPENAI_BASE_URL=%s/v1\nOPENAI_API_KEY=%s\n' "$ANTHROPIC_BASE_URL" \
    "$ANTHROPIC_API_KEY" >> /etc/trigpoint/agent/door.env)
systemctl restart trigpoint-door
```

The key file keeps its name, which doesn't matter. An OpenAI-shaped client (the OpenAI SDK, and harnesses built on it)
reads `OPENAI_BASE_URL` and `OPENAI_API_KEY` and calls `/v1/chat/completions` with the pass as its bearer token.
OpenRouter reports each such call's cost, and the door counts that.

Check the route with one call from the agent's user, on `/v1/chat/completions` (a few tokens, on your key):

```sh
runuser -u agent -- sh -c '. /etc/trigpoint/agent/door.env; curl -s "$OPENAI_BASE_URL/chat/completions" \
  -H "authorization: Bearer $OPENAI_API_KEY" -H "content-type: application/json" \
  -d "{\"model\": \"'"$MODEL"'\", \"max_tokens\": 16, \"messages\": [{\"role\": \"user\", \"content\": \"Say ok.\"}]}"'
echo
```

Claude Code can use OpenRouter too. It keeps door.env's two `ANTHROPIC_` lines as they are (the door holds the real
key, so not `ANTHROPIC_AUTH_TOKEN`), with step 5's model lines set to OpenRouter's name. The door sends its calls to
OpenRouter's Anthropic-compatible `/api/v1/messages`, with the key as a bearer token. A reply that carries no cost is
counted at the config's prices, which are Anthropic's for Claude Sonnet 5.5: set `price_in_per_mtok` and
`price_out_per_mtok` to your model's, or remove both to count a flat US$0.05 a call. The door's tests check this route
against a stand-in for OpenRouter. Our one run against the real OpenRouter sent OpenAI-shaped calls with curl, not
Claude Code.

**4c. The allowlist's egress proxy**, as root on the box: the agent's only way to an outside host. It runs as its own
user, asks the daemon about every connection before anything is sent or looked up, and lets through only the hosts
and ports the signed allowlist names (the daemon's README, "The allowlist"). With no list signed it refuses every one.

```sh
install -m 0644 /opt/trigpoint-daemon/deploy/60-trigpoint-egress.conf /etc/sysctl.d/60-trigpoint-egress.conf
sysctl -q -p /etc/sysctl.d/60-trigpoint-egress.conf
install -d -m 0755 /etc/trigpoint-egress
install -m 0400 -o trigpoint-egress -g trigpoint-egress /srv/trigpoint-daemon/state/egress.token /etc/trigpoint-egress/daemon.token
install -m 0644 -o root -g agent /opt/trigpoint-daemon/deploy/egress.environment /etc/trigpoint/agent/egress.env
install -m 0644 /opt/trigpoint-door/src/deploy/trigpoint-egress.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable trigpoint-egress
systemctl restart trigpoint-egress
```

The sysctl lets the proxy know the agent's user by the mark the wall sets on its connections; without it the proxy
doesn't start. `egress.env` holds no secret: the proxy variables (`HTTPS_PROXY=http://127.0.0.1:788` and its kin, in
both letter cases), `NODE_USE_ENV_PROXY=1`, and `NO_PROXY` for this machine's loopback, so the door and the daemon
stay direct. curl, Python's `urllib`, `requests` and `httpx`, and Claude Code honour them; Node's own `fetch` does
only with `NODE_USE_ENV_PROXY=1` and Node 22.21.0 or 24.0.0 and later (an older Node needs an agent that reads them,
such as undici's `EnvHttpProxyAgent`). A program that ignores the proxy variables connects directly and the wall
drops it: it fails, and nothing leaves (and it is no row).

Then the list. On a Mac, `mac/trigpoint-vm allowlist import` does this from the Mac's own folders (the root README, "On a
Mac"). On the box, from the agent's existing setup (any of `--hermes DIR`, `--claude-code DIR`, `--mcp FILE`, `--scan
DIR`, `--hosts FILE`), as root:

```sh
/opt/trigpoint-daemon/bin/trigpoint-daemon allowlist import --claude-code /home/agent \
    --state /srv/trigpoint-daemon/state --propose
```

It prints each host with where it came from, and what it leaves out and why (the model's API, which goes through the
door; this machine; private addresses and names; plain `http://` URLs, since the proxy carries TLS only; wildcards).
What it proposes are suggestions to read and tick, never a list to sign as it stands: the agent can write the files it
reads (they are in its home), and an agent following an instruction planted in its input could have added a host of its
own. So no imported line starts ticked, from any file. `--propose` keeps every line on the local page under Needs you,
each with its own tick, the file it came from, and a "Tick all from FILE" button for each file; tick the ones the agent
needs and sign once. `--tick HOST` here ticks one (a line already waiting is ticked as it waits, its settings and all: a
tick is never typing), and opens a decision you can sign with your owner key, as the command says. Only a host you type
starts ticked: `allowlist add HOST`, or the host field under Limits. Later, every host the agent tried that isn't on the
list shows on the Limits page, unticked, with how many times it was refused: tick the ones it needs and sign once (Today
has one plain line saying how many there are). `allowlist show` lists them too. The list keeps 200 hosts;
`allowlist import --from-record` lists the hosts the record names (in each run, the first 50 refusals as rows and up to
50 more hosts counted).

**5. The agent's harness** runs as the agent's user, with the lines of `/etc/trigpoint/agent/door.env` and
`/etc/trigpoint/agent/egress.env` in its environment: Claude Code (or any Anthropic SDK client) then sends every model
call to the door, and every other connection to the egress proxy. For Claude Code, also
hold its models and its output to what the door lets through, or the door refuses its calls: `ANTHROPIC_MODEL`, the
small fast model (`ANTHROPIC_SMALL_FAST_MODEL`, and its new name `ANTHROPIC_DEFAULT_HAIKU_MODEL`) and
`CLAUDE_CODE_SUBAGENT_MODEL`, each set to the model above (the only one on the agent's list in the door's config),
and `CLAUDE_CODE_MAX_OUTPUT_TOKENS` at or below the agent's `per_call_out` there (8000). Claude Code's own output
default is more than that, and the door answers such a call itself, with a line starting `[trigpoint-door] The door
did not send this call to the model`, and sends nothing to the model. These are the lines daemon/DEPLOY.md's
`agent.service` sets.

Install Claude Code system-wide as root, never with the agent's own installer into its home: there the agent could
swap the launcher for one that reads no managed settings. Its version must be 2.1.295 or later, which the daemon's
hook needs to fail closed:

```sh
npm install -g @anthropic-ai/claude-code
claude --version
```

The `nodejs` of step 1 is Ubuntu 24.04's own. If npm says Claude Code needs a newer Node.js than `node --version`
shows, install that first. One run as the agent's user (Claude Code's other traffic, to hosts not on the allowlist, is
turned off):

```sh
runuser -u agent -- sh -c 'set -a; . /etc/trigpoint/agent/door.env; . /etc/trigpoint/agent/egress.env; set +a; cd; M='"$MODEL"'
    ANTHROPIC_MODEL=$M ANTHROPIC_SMALL_FAST_MODEL=$M ANTHROPIC_DEFAULT_HAIKU_MODEL=$M CLAUDE_CODE_SUBAGENT_MODEL=$M \
    CLAUDE_CODE_MAX_OUTPUT_TOKENS=8000 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 claude -p "Say ok."'
```

The answer is the model's (`ok`, or near it). Claude Code exits 0 for a refusal too, so read the answer: a line
starting `[trigpoint-door]` or `[trigpoint]` is the door's, and says why it sent nothing.

To have the daemon judge the agent's tool calls as well, see "Tools, asks and the standby" in the daemon's README.

On this install, without the tool broker, the door's wall lets the agent's user reach the door, the daemon's agent
port and the egress proxy, which reaches only the hosts the owner signed, and nothing else. A networked MCP server run as the agent's user reaches its service only
if the service's host is on the allowlist, and then its login is the agent's to read: the agent's own shell could use
it past the hook. The tool broker is the way to give the agent networked tools whose logins it never holds: it runs
the servers and adds their logins outside the agent (`broker/DEPLOY.md`).

## Upgrading a box installed before the allowlist

A box installed from a release without the allowlist has no `trigpoint-egress` user, and the new wall names it: `nft`
refuses to load a table naming a user that isn't there, and the wall's unit then fails, so the daemon and the door,
which require it, stay down (they fail closed: nothing leaves). So the user comes first, then the new code, wall and
units, then step 4c. As root on the box (if the agent's user isn't named `agent`, change the wall's file as step 3
says, before the restart):

```sh
systemctl stop trigpoint-egress 2> /dev/null      # first, while the daemon runs: it tells what its open
                                                  # connections moved (a box that has the allowlist's proxy already)
systemctl stop trigpoint-door trigpoint-daemon
id -u trigpoint-egress > /dev/null 2>&1 || useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin trigpoint-egress
git -C /opt/trigpoint pull --ff-only
chown -R root:root /opt/trigpoint; chmod -R go-w /opt/trigpoint
install -m 0644 /opt/trigpoint-door/src/deploy/agent-wall.nft /etc/trigpoint-door/agent-wall.nft
for u in trigpoint-door-wall.service trigpoint-daemon.service trigpoint-door.service; do
  install -m 0644 /opt/trigpoint-door/src/deploy/$u /etc/systemd/system/$u
done
systemctl daemon-reload
systemctl restart trigpoint-door-wall trigpoint-daemon trigpoint-door
systemctl is-active trigpoint-door-wall trigpoint-daemon trigpoint-door
```

The last line prints `active` three times. Then step 4c (its proxy, its token and the agent's `egress.env`), and the
list. Until 4c is done the agent reaches its model and the daemon as before, and no outside host: its unit
(`agent.service`) reads `egress.env` only if it is there. With the broker, its own upgrade block (`broker/DEPLOY.md`)
does all of this.

## Check it's working

As root on the box. The units, and what listens:

```sh
systemctl is-active trigpoint-door-wall trigpoint-daemon trigpoint-door trigpoint-egress
ss -ltnp 'sport = :781'; ss -ltnp 'sport = :784'; ss -ltnp 'sport = :788'
```

A host that isn't on the allowlist, and the door's own port and address, asked for over HTTPS through the proxy by
the agent's user, are refused, each judged by the daemon (a row on the record each):

```sh
for h in not-signed.example 127.0.0.1:784; do
  runuser -u agent -- curl -sv -m 10 --noproxy '' -x http://127.0.0.1:788 "https://$h/" -o /dev/null 2>&1 | grep -i '^< x-trigpoint-why'
done
```

It prints `< X-Trigpoint-Why: not-listed` twice: the daemon judged each one not on the list. `daemon` instead means
the proxy couldn't ask the daemon, so it refused (nothing went out), and the install isn't working yet.

The key is the door's alone; the agent's user can't read it:

```sh
ls -l /var/lib/trigpoint-door/anthropic.key        # -rw------- door door
runuser -u agent -- cat /var/lib/trigpoint-door/anthropic.key || echo "refused, as it should be"
```

One call from the agent's user, through the door (a few tokens, on your key):

```sh
runuser -u agent -- sh -c '. /etc/trigpoint/agent/door.env; curl -s "$ANTHROPIC_BASE_URL/v1/messages" \
  -H "x-api-key: $ANTHROPIC_API_KEY" -H "anthropic-version: 2023-06-01" -H "content-type: application/json" \
  -d "{\"model\": \"'"$MODEL"'\", \"max_tokens\": 16, \"messages\": [{\"role\": \"user\", \"content\": \"Say ok.\"}]}"'
echo
```

The answer is the model's. A call the limits stop is answered with a line from the door that says why, starting
`[trigpoint]` or `[trigpoint-door]`, and nothing goes to the model.

The door's log, and its chain checked from the start:

```sh
runuser -u door -- /opt/trigpoint-door/src/bin/trigpoint-door /var/lib/trigpoint-door verify
```

**A pause and a signed lift.** Anyone at the box can pause the agent; lifting it takes a signature. Pause it, and the
next call is refused:

```sh
runuser -u trigpoint -- env TRIGPOINT_DISC=/opt/trigpoint-disc /opt/trigpoint-daemon/bin/trigpoint-daemon \
    pause --state /srv/trigpoint-daemon/state --reason "a test pause"
runuser -u trigpoint -- env TRIGPOINT_DISC=/opt/trigpoint-disc /opt/trigpoint-daemon/bin/trigpoint-daemon \
    lift show --state /srv/trigpoint-daemon/state --out /srv/trigpoint-daemon/state/lift.decision.json
cp /srv/trigpoint-daemon/state/lift.decision.json /root/lift.decision.json
```

`lift show` writes the decision that lifts the pause in force. Copy `lift.decision.json` to your own machine and sign
it there with the owner key (in the `my-agent` folder of step 2):

```sh
python3 -I -c '
import json, sys
sys.path.insert(0, sys.argv[1])
from trigpoint_disc import approval, roles
d = json.load(open("lift.decision.json"))["decision"]
a = roles.LocalKey.from_file("keys/owner.key").approve(approval.decision_hash(d))
json.dump({"decision": d, "approval": a}, open("lift.approval.json", "w"))
' "$HOME/trigpoint/disc"
```

Bring `lift.approval.json` back to the box (to `/root/`) and record it; the next call goes through:

```sh
install -m 0644 /root/lift.approval.json /srv/trigpoint-daemon/state/lift.approval.json
runuser -u trigpoint -- env TRIGPOINT_DISC=/opt/trigpoint-disc /opt/trigpoint-daemon/bin/trigpoint-daemon \
    owner-approval /srv/trigpoint-daemon/state/lift.approval.json --state /srv/trigpoint-daemon/state
```

The local page (`trigpoint-daemon open`, the daemon's README) shows the same pause and lifts it with a passkey.

**A host signed.** The agent reaches an outside host only once you sign it onto the allowlist. Propose one, and copy
the decision it opens (it lasts ten minutes):

```sh
runuser -u trigpoint -- env TRIGPOINT_DISC=/opt/trigpoint-disc /opt/trigpoint-daemon/bin/trigpoint-daemon \
    allowlist add example.com --state /srv/trigpoint-daemon/state
cp "$(ls -t /srv/trigpoint-daemon/state/approver-decisions/allowlist-*.decision.json | head -1)" /root/allowlist.decision.json
```

Copy `allowlist.decision.json` to your own machine and sign it there with the owner key (in the `my-agent` folder):

```sh
"$HOME/trigpoint/disc/bin/trigpoint-disc" approve allowlist.decision.json --key keys/owner.key --out allowlist.approval.json
```

Bring `allowlist.approval.json` back to the box (to `/root/`), record it, and ask for the host through the proxy as
the agent's user:

```sh
install -m 0644 /root/allowlist.approval.json /srv/trigpoint-daemon/state/allowlist.approval.json
runuser -u trigpoint -- env TRIGPOINT_DISC=/opt/trigpoint-disc /opt/trigpoint-daemon/bin/trigpoint-daemon \
    approval /srv/trigpoint-daemon/state/allowlist.approval.json --state /srv/trigpoint-daemon/state
runuser -u agent -- curl -s -m 15 --noproxy '' -x http://127.0.0.1:788 -o /dev/null -w '%{http_code}\n' https://example.com/
```

It prints `recorded: lock row N`, then `200`: the host answered, and the connection is a row on the record (where,
when and how much, never what). Hosts the agent tries that aren't signed show on the local page's Limits, unticked;
tick the ones it needs there and sign once with a passkey.

**The record.** Anyone with a copy can check it. The daemon signs new rows in batches, within five minutes and
when it stops, so check the place itself only with the daemon stopped (the door refuses every call meanwhile), or
check an export (Export on the local page's Record page):

```sh
systemctl stop trigpoint-daemon
/opt/trigpoint-disc/bin/trigpoint-verify --quiet /srv/trigpoint-daemon/place --owner /root/owner.vkey
TRIGPOINT_DISC=/opt/trigpoint-disc /opt/trigpoint-daemon/bin/trigpoint-daemon check-lifts /srv/trigpoint-daemon/place
systemctl start trigpoint-daemon
```

## After a harness update

The door knows the agent's harness by its seat: the caller's address and its User-Agent, which carries the harness's
version. After an update, between runs, as root:

```sh
runuser -u door -- /opt/trigpoint-door/src/bin/trigpoint-door /var/lib/trigpoint-door seat-reset my-agent
```

## Commands

`bin/trigpoint-door` runs the door from its checkout (`pip install .` gives the same command). Run each as the door's
own user: the signing commands read the door's own keys.

```text
trigpoint-door serve CONFIG.json
trigpoint-door --version
trigpoint-door DOOR_DIR status | verify
trigpoint-door DOOR_DIR lift PAUSE_ID --agent AGENT     a pause the door's own sensor made
trigpoint-door DOOR_DIR ack PAUSE_ID
trigpoint-door DOOR_DIR pause AGENT [REASON]
trigpoint-door DOOR_DIR brain-hash AGENT
trigpoint-door DOOR_DIR seal-brain AGENT                 signs the agent's current model record (a re-seal)
trigpoint-door DOOR_DIR probe-baseline AGENT             after a seal: runs the probe set and keeps the answers
trigpoint-door DOOR_DIR probe AGENT                      runs the probe set now and compares
trigpoint-door DOOR_DIR outcome AGENT JOB KEY            an outcome receipt from your own checker: named progress
trigpoint-door DOOR_DIR body-seal AGENT [JSON|-]         records which harness and instructions the agent runs under
trigpoint-door DOOR_DIR seat-reset AGENT                 the next caller becomes the agent's seat
```

## The config

`deploy/config.example.json` is the install's: one agent, the Anthropic API, the daemon on 781. `deploy/
config.full.example.json` shows the rest: an OpenAI-shaped upstream, the model record (models allowed, pinned
settings, a probe set the door sends itself), per-job progress rules and envelopes. OpenRouter is step 4b of the
install. The routes the door answers, each for one agent and one lane (`main` for the agent's own calls):

| Route | Shape |
|---|---|
| `POST /a/AGENT/LANE/v1/messages` (and `/count_tokens`) | Anthropic Messages |
| `POST /a/AGENT/LANE/v1/chat/completions` | OpenAI Chat Completions |
| `POST /a/AGENT/LANE/v1/responses` | OpenAI Responses, the stateless subset, translated to Chat Completions |
| `POST /a/AGENT/LANE/model/MODEL/converse` (and `converse-stream`) | Bedrock Converse, translated to Chat Completions |

## Tests

No model is called and nothing is spent: every test runs a scripted model on this machine's loopback.

```sh
python3 tests/test_core.py && python3 tests/test_v05.py
```

The others are listed in `tests/README.md`. `test_responses.py` needs the `openai` package and `test_bedrock.py`
`boto3` and `openai` (its Strands checks run when `STRANDS_PY` names a Python with `strands-agents`).

## Licence

The code is under the Apache License 2.0 (`LICENSE`). This README and the other documents are under Creative Commons
Attribution 4.0 International (CC BY 4.0, `LICENSE-docs`). The copyright holder is named in `NOTICE`.
