# Trigpoint

**Is it still the agent you signed off on, and is it getting better at the job?**

- **The agent never holds its keys.** Owner approvals are signed off its machine; where the daemon is installed, it
  holds the log key, and the door, the part of the daemon that holds the model key, keeps that key out of the
  agent's reach.
- **See exactly what changed.** Every change to the agent's instructions, limits or approvers carries a signature over
  that exact change, and one disc per agent keeps them as the agent moves between harnesses.
- **Anyone can check the record.** It records every call it makes with its keys, witnesses you choose can cosign it
  (by hand in v0.1: nothing sends them checkpoints), and `trigpoint-verify` checks it from the disc alone.

The lock is aimed at the agent, not at whoever has root on the box. Root, the daemon's user and whoever
holds the log key can rewrite what is on that machine; only what left it (a witness's cosignature, a checkpoint
someone else holds, an export) shows that they did.

## What v0.1 answers

Trigpoint's aim: anyone who has to rely on an agent can check what it did, which limits stopped it and what changed,
without taking the operator's word or ours.

v0.1 answers the first half of the question, "is it still the agent you signed off on?": the lock (signed instructions,
limits and approvals; the daemon keeps the agent to its limits and approvals, and keeps and fingerprints its signed
instructions) and the witness (a record that anyone can check, and that witnesses you choose can cosign: in v0.1 nothing sends a
checkpoint to a witness, so a box's record is `consistent-unwitnessed` unless you export it and have it cosigned by
hand, KNOWN_LIMITS.md). "Is it getting better at the job?"
is designed in (each disc has a reflection slot and a growth log, where proposals and the owner's decisions on them
are kept), but not shown yet: v0.1 ships no reflection runner. [KNOWN_LIMITS.md](KNOWN_LIMITS.md) lists what this
release does not do. Two of those matter before you install the box:

- **The agent reaches its model, the daemon, and the hosts you signed for it.** The box install walls the agent off, by
  design: through its own OS user and an nftables wall, it reaches its model through the door, the daemon's agent port,
  and outside hosts only through the allowlist's egress proxy (a preview), which lets through exactly the hosts and
  ports on the allowlist you signed; with the tool broker (a preview), GitHub and Slack through their MCP servers too.
  Everything else the agent asks the proxy for is refused, and recorded; a connection that tries to go around the proxy
  is dropped by the wall, with no row (KNOWN_LIMITS.md). Without the broker, its name lookups still go out through
  systemd-resolved on the box (KNOWN_LIMITS.md). The allowlist's install lines have run on one box (21 Dec 2026, a fresh
  Ubuntu 24.04 LXD container, systemd 255 without `+BPF_FRAMEWORK`), as the candidate stood that day, before two later
  fixes; KNOWN_LIMITS.md, "The allowlist", says what that run covered. The list starts empty. `trigpoint-daemon
  allowlist import` proposes lines from the agent's existing setup (its Hermes config, its MCP servers, Claude Code's
  settings, its code); it never ticks them: you tick the ones the agent needs on the local page and sign once. A host
  the agent tries that isn't on the list is refused before anything is sent, and shows on the local page's Limits,
  unticked, for you to tick and sign. Every connection is on the record: where, when and how much, never what (the proxy
  doesn't decrypt TLS). A host on the list can still be sent anything the agent has: the allowlist bounds where data
  goes, not what (KNOWN_LIMITS.md, "The allowlist").
- **The owner's runner puts the instructions in place.** The daemon keeps the agent's signed instructions on the disc,
  and the record's seal rows fingerprint them, but v0.1 doesn't hand them to the harness: the owner's runner (or the
  owner) installs them where the harness reads them, such as Claude Code's managed CLAUDE.md. So a seal records the
  instructions signed on the disc, not what the harness read. Delivering the instructions to the harness comes next.

## What is here

| Folder | What it is | Status |
|---|---|---|
| [`disc/`](disc/README.md) | The disc format ([SPEC.md](disc/SPEC.md)), the checker `trigpoint-verify`, `trigpoint-disc`; `trigpoint-witness` and the leak probe `trigpoint-leakprobe` are previews (disc/README.md, "PREVIEW in v0.1") | v0.1 |
| [`daemon/`](daemon/README.md) | Holds the log key beside a running agent, writes its disc, keeps the agent to its limits, asks the owner | preview |
| [`door/`](door/README.md) | The door, the part of the daemon that holds the model key: the agent's only route to its model, which asks the daemon before each call | preview |
| [`broker/`](broker/README.md) | The tool broker (GitHub and Slack only): runs the services' MCP servers itself, asks the daemon about every tool call, and keeps the services' logins out of the servers | preview |
| `golden/` | End-to-end tests that run this README's and AGENTS.md's steps word for word | |
| `tools/` | The release scan, the words check and the drift lock CI runs | |

With the broker in front of the agent's MCP servers, ask-every-time approvals work for harnesses that use MCP tools
(run with Hermes, Claude Code, LangGraph, the OpenAI Agents SDK and Strands), and the services' logins are added on
the way out by a forwarder the agent can't use.

> **PREVIEW: `daemon/`, its box install with `door/`, and `broker/`.** All three are still under review. The box
> install is the door's README, ["Install on a fresh Ubuntu 24.04 box, beside the
> daemon"](door/README.md#install-on-a-fresh-ubuntu-2404-box-beside-the-daemon), then the broker's,
> [broker/DEPLOY.md](broker/DEPLOY.md) ("Install, in order"): previews, done by hand step by step on a test box first,
> never on a machine you depend on. Approvals from a phone are coming after the first release. The daemon, the door
> and the broker run on Linux (Ubuntu 24.04 tested); on a Mac, run them in a VM with `mac/trigpoint-vm` ("On a Mac").
> The quickstart below needs none of them. On the box, the agent reaches its model, the daemon and the hosts on the
> allowlist you signed (a preview, whose install lines have run on one box (21 Dec 2026, a fresh Ubuntu 24.04 LXD
> container, systemd 255 without `+BPF_FRAMEWORK`), as the candidate stood that day, before two later fixes;
> KNOWN_LIMITS.md, "The allowlist", says what that run covered), and with the broker GitHub and Slack; everything else
> it asks the proxy for is refused and recorded, a connection around the proxy is dropped by the wall, and without the
> broker its name lookups still go out through systemd-resolved on the box; and you (or your runner) put its signed
> instructions where its harness reads them ("What v0.1 answers", above).

## Quickstart (the disc, about 5 minutes)

You need `git` and Python 3.11 or later, nothing else. On Ubuntu 24.04: `sudo apt install git python3-venv` if
either is missing. On macOS, the `python3` that comes with the Xcode command line tools is 3.9, too old: install
Python 3.12 from python.org or with `brew install python`. Run these in a new, empty folder, in bash or zsh.

<!-- golden:readme-install -->
```sh
git clone https://github.com/trigpoint-labs/trigpoint.git trigpoint
cd trigpoint
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install --quiet ./disc
trigpoint-verify --version
```

```text
...
trigpoint-verify 0.1.0
```
<!-- /golden:readme-install -->

Check the example agent's disc, pinning its owner's key and its witness's key:

<!-- golden:readme-example -->
```sh
trigpoint-verify disc/examples/agent/example-agent.disc \
  --owner disc/examples/agent/owner.vkey --witness disc/examples/agent/witness.vkey
```

```text
consistent-unwitnessed: the record is intact and matches what you pinned, but no witness you trust has seen it all grow, so it could have been rewritten before anyone outside looked
more: --detail prints the full report, with the keys used and what this result does not show
result: consistent-unwitnessed
```
<!-- /golden:readme-example -->

The first line is the checker's answer, and the last line is the result word that scripts read. `--detail` prints the
full report: which key bound what, and what the result does not show.

The witness you pinned cosigned the record's checkpoint, but only once. One cosignature is a first sighting: it says
nothing about what was in the log before the witness first saw it, so the result stays *consistent-unwitnessed*. A log
is *witnessed* once a witness you trust has cosigned two of its checkpoints, at two sizes (the full report's `cannot
check: history before a trusted witness or you looked` line says the same).

Make a disc of your own, record one tool call, and check it. Then change one byte of the export and check again.
The disc's format calls the model `brain` and the instructions `papers`, so the commands below say `--brain`
and `--paper`. `trigpoint-disc init mine` makes the disc as a folder, `mine/`, which the commands call a **place**;
`export` writes a place as one file.

<!-- golden:readme-own-disc -->
```sh
cd .. && mkdir my-agent && cd my-agent
trigpoint-disc keygen keys --disc my-agent
printf '# What it stands for\n\nKeeps a reading list.\n' > stands-for.md
printf '{"tool_calls_per_hour": 60}' > caps.json
printf '{"trigger": {"rows": 2000, "runs": 20, "notable": 5}, "min_gap_s": 3600, "max_gap_s": 604800, "budget": {"proposals": 1}, "lands_in": "growth"}' > reflection.json
printf 'my harness, version 1\n' > harness.txt
printf 'my model settings\n' > brain.txt
trigpoint-disc init mine --disc my-agent --owner-key keys/owner.key --log-key keys/log.key \
  --paper stands-for.md=stands-for.md --caps caps.json --reflection reflection.json \
  --harness my-harness=harness.txt --brain my-model=brain.txt
trigpoint-disc append mine --type tool-call --data '{"tool": "get_issue", "results": 3}'
trigpoint-disc checkpoint mine --log-key keys/log.key
trigpoint-disc sign mine --log-key keys/log.key
trigpoint-verify --quiet mine --owner keys/owner.vkey
trigpoint-disc export mine mine.disc
python3 -c "import sys; p = sys.argv[1]; d = open(p, 'rb').read(); open(p, 'wb').write(d.replace(b'get_issue', b'get_issuf', 1))" mine.disc
trigpoint-verify --quiet mine.disc --owner keys/owner.vkey
echo "exit $?"
```

```text
...
made disc my-agent in mine
...
record row 1
...
signed mine/manifest.json
result: consistent-unwitnessed
...
fails: changed-member: member 'logs/record.jsonl' does not match its size and digest in the manifest [MEM-4]
result: fails
exit 1
```
<!-- /golden:readme-own-disc -->

`init` writes record row 0 itself, the seal row (fingerprints of the harness, the model and the instructions), so
the tool call you append is row 1. `checkpoint` prints each checkpoint file it writes, such as
`witness/record/2.note`, the record log's signed checkpoint at 2 rows: a place's `witness/` folder holds every log's
checkpoints, whether or not a witness ever cosigns them.

`keys/owner.key` approves changes: on a real disc it stays on your own machine, never the agent's. `keys/log.key`
signs checkpoints and sits beside the agent (with the daemon, the daemon holds it). `keys/owner.vkey` is what you
give to people who check your disc. The last line of a check is its result; what each result means, and every
command's exit statuses, are in the disc's README ("What a result means", "Exit statuses, every command").

Next: the disc's [walk-through](disc/README.md#a-walk-through) (witnesses, approvals made on another device,
public exports), and [AGENTS.md](AGENTS.md), which goes on to approvals, a check on a second checkout and the
daemon's pause and signed lift.

## On a Mac

The box install (the daemon and the door) runs on Linux only: it needs separate OS users, an nftables wall around the
agent's user, systemd, and a Claude Code hook that root owns. `mac/trigpoint-vm` runs that same install, step for
step, inside an Ubuntu 24.04 virtual machine on your Mac, made with [Lima](https://lima-vm.io) on Apple's
Virtualization framework. It is a preview, as the box install is: it was run on one Apple Silicon Mac, before the
allowlist's steps were added. You need macOS 13 or later, Homebrew, and a model
key. It asks before it installs Lima (`brew install lima`) or Python 3.12, and never installs Homebrew for you.

```sh
mac/trigpoint-vm up        # says what it will do, asks, makes the VM and installs the box in it (can take a while on the first install: it downloads an Ubuntu image and builds the parts)
mac/trigpoint-vm page      # the daemon's local page, http://localhost:781, in your browser
mac/trigpoint-vm shell     # a terminal in the VM as the agent's user: run claude there
mac/trigpoint-vm owner     # a terminal in the VM as its admin user, with sudo: the owner's side
mac/trigpoint-vm status    # and stop, destroy (destroy asks first)
mac/trigpoint-vm allowlist import ~/.hermes   # propose the hosts the agent may reach, from its setup on this Mac
```

Run it again at any time: it carries on from the first step not done, and changes nothing already done. `--dry-run`
prints every command it would run on the Mac and runs none.

- **The install is the docs' own.** Every line run in the VM is a block of the door's README, "Install on a fresh
  Ubuntu 24.04 box, beside the daemon" (and the hook from the daemon's README, "Tools, asks and the standby"), word
  for word but for a few named substitutions: the release comes from your Mac as a tarball rather than a clone, and
  the agent's name and model from the flags. `mac/vm/steps.json` lists every block of those sections and what is
  done with it; `tools/tests/test_mac_vm.py` fails when a doc and the install drift apart.
- **The owner key stays on the Mac.** The door's README step 2 runs on your Mac, in
  `~/trigpoint-owner/trigpoint/my-agent`; only the place, its log key and the owner key's public half go to the VM.
- **No folder of your Mac's is in the VM.** Lima's plain mode, `mounts: []`, no ssh agent and none of your ssh
  keys. `--project PATH` (when the VM is made) shares that one folder read-write: the agent can then read, change and
  delete everything in it.
- **Your model key** is typed once, at a hidden prompt on the Mac, and goes on the key step's input straight into the
  door's key file in the VM (the door's user's, 0600). It is never written on the Mac, never a command's argument,
  never in a log.
- **Two users.** The agent's user is `agent`: no sudo, no password, its network only what the wall allows (the door's
  wall, or with `--broker` the broker's). Lima's own user in the VM, `lima`, has sudo: it is the owner's side.
- **What the agent reaches.** Its model through the door, the daemon's agent port, the hosts on the allowlist you
  signed (through the egress proxy, 788 in the VM), and with `--broker` GitHub and Slack through their MCP servers; no
  other site or API ("What v0.1 answers", above). Nothing in the VM puts its
  signed instructions where Claude Code reads them: that is yours to do, in `mac/trigpoint-vm owner`.
- **One port.** The local page, 781 in the VM, is forwarded to 781 on the Mac, and nothing else is: Lima listens on
  every address of the Mac for it and closes each connection that doesn't come from the Mac itself (KNOWN_LIMITS.md,
  "On a Mac"). It has to be 781 on both sides: the page answers only at `localhost:781`, and its passkeys belong to that address.
  Lima also listens on the Mac's loopback for its own use: the VM's ssh port, and its host resolver, the DNS server
  the VM looks names up with (KNOWN_LIMITS.md, "On a Mac").

**The allowlist.** `mac/trigpoint-vm allowlist import [FOLDER...]` reads the agent's setup where it is now, on your
Mac (a Hermes folder, `~/.hermes` by default; a folder with Claude Code's `.mcp.json` or `.claude`; or a project's
code), prints each host with where it came from and what it leaves out, and, if you say so, proposes the hosts to the
VM's daemon. Only the lines to add go into the VM: never a key or a config file. What it proposes are suggestions to
read and tick: the agent may have written any of those files (a project folder shared with the VM is the agent's to
change), so none starts ticked. The proposal waits on the local page under Needs you, each line with its own tick and a
"Tick all from FILE" button for each file; tick the ones the agent needs and sign once. `up --allowlist-from FOLDER`
does the same at the end of `up`. Hosts the agent tries later that aren't on the list show on Limits, unticked.
`allowlist add HOST[:PORT]` proposes one more host; `allowlist show` lists what is signed, today's counts, and the
hosts the agent tried that aren't on it.

Then, as on any box: open the page, set up signing, and add its passkey as an approver with the owner key, which
is on your Mac with the disc's tools (the daemon's README, "Adding an approver"; `mac/trigpoint-vm owner` gives the
VM's side, `sudo -u trigpoint env TRIGPOINT_DISC=/opt/trigpoint-disc /opt/trigpoint-daemon/bin/trigpoint-daemon
approvers --state /srv/trigpoint-daemon/state`).

With `--broker`, `up` goes on with broker/DEPLOY.md, "Install, in order". Three of its steps are the owner's, and
it leaves them to you, in `mac/trigpoint-vm owner`: GitHub's server program (step 2), the tool list, signed on the
local page (step 6), and each service's login and its pin, at their hidden prompts (step 10). Until then the broker
runs, and refuses every call to a server with no login or pin. On an Apple Silicon Mac, step 2 can't be done yet:
GitHub's server is pinned for amd64 only (KNOWN_LIMITS.md, "The tool broker"), so GitHub's calls stay refused there.

`mac/trigpoint-vm checks` runs the VM's own checks: nothing of the Mac's in the VM, no sudo and no key for the agent's
user, the wall, the units, the door's log. `mac/test-on-a-mac.sh` runs `up` and every check, with two small model
calls, a pause and a lift signed on the Mac, and writes what it found to `~/trigpoint-test/results/` (`--fresh`
first takes away a test VM an earlier run left, which keeps that run's install).
[KNOWN_LIMITS.md](KNOWN_LIMITS.md), "On a Mac", says what the VM doesn't do.

## More

- [KNOWN_LIMITS.md](KNOWN_LIMITS.md): what this release does not do, or does only within limits.
- [SECURITY.md](SECURITY.md): how to report a problem privately.
- [CONTRIBUTING.md](CONTRIBUTING.md): tests, the drift lock, and what a change needs.
- [AGENTS.md](AGENTS.md): the same steps, numbered, for a coding agent.
- Each part's own README: [disc](disc/README.md), [daemon](daemon/README.md), [door](door/README.md),
  [broker](broker/README.md).

## Licence

Code: Apache-2.0 ([LICENSE](LICENSE)). SPEC.md and the documents: CC BY 4.0 ([LICENSE-docs](LICENSE-docs)). The
copyright holder is named in [NOTICE](NOTICE); the third-party parts, each with its licence, in
[THIRD_PARTY.md](THIRD_PARTY.md). `SOURCES.txt` is the release's provenance note: `preview 1`
for a tree that holds the preview parts (the daemon, the door and the broker), and for each part the commit of its own
working repository (not public) it was first taken from. The parts have changed in this repository since, so to name
what you ran, in a report or an issue, give this repository's commit (`git rev-parse HEAD`).
