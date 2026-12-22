# Trigpoint, for coding agents

Plain steps to install Trigpoint, run its quickstart and run its checker. Each step is a shell block, then the
output it gives.

How to follow them:

1. Run every block in order, in one bash or zsh shell, starting in a new, empty folder. Later steps use files and
   the virtual environment earlier steps made.
2. Compare what you get with the output shown. `...` stands for any number of lines (none included): the keys,
   hashes and times that differ on each run, and the job lines an interactive shell prints (step 7). Every other line
   must match exactly, in order.
3. If a step's output differs, stop and report the step's number, the command and the whole output. Don't work
   around it.
4. Never print, copy or paste a file ending in `.key`: those are private keys. `.vkey` and `.pub` files are public.

Needs: `git` and Python 3.11 or later (step 7, the daemon, runs on Linux only). Ubuntu 24.04: `sudo apt install git
python3-venv` if either is missing. macOS: the Xcode tools' `python3` is 3.9, too old; use Python 3.12 from
python.org or Homebrew.

## 1. Get the code

<!-- golden:agents-get -->
```sh
git clone https://github.com/trigpoint-labs/trigpoint.git trigpoint
cd trigpoint
ls *.md
ls -d daemon disc door
```

```text
...
AGENTS.md
CONTRIBUTING.md
KNOWN_LIMITS.md
README.md
SECURITY.md
THIRD_PARTY.md
daemon
disc
door
```
<!-- /golden:agents-get -->

## 2. Install the disc's commands in a virtual environment

<!-- golden:agents-install -->
```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install --quiet ./disc
trigpoint-verify --version
trigpoint-disc --version
```

```text
...
trigpoint-verify 0.1.0
trigpoint-disc 0.1.0
```
<!-- /golden:agents-install -->

This installs four commands: `trigpoint-verify` (the checker), `trigpoint-disc`, `trigpoint-witness` and
`trigpoint-leakprobe`. They need nothing outside Python's standard library.

## 3. Check the example disc

<!-- golden:agents-example -->
```sh
trigpoint-verify disc/examples/agent/example-agent.disc \
  --owner disc/examples/agent/owner.vkey --witness disc/examples/agent/witness.vkey
echo "exit $?"
```

```text
consistent-unwitnessed: the record is intact and matches what you pinned, but no witness you trust has seen it all grow, so it could have been rewritten before anyone outside looked
more: --detail prints the full report, with the keys used and what this result does not show
result: consistent-unwitnessed
exit 0
```
<!-- /golden:agents-example -->

The first line is the checker's answer. The last line before `exit` is the result; exit 0 means it passes. What each
result means, and every exit status, are in disc/README.md ("What a result means", "Exit statuses, every command").
`trigpoint-verify --detail` prints the full report: its lines starting `cannot check:` say what the file cannot show;
report them with the result.

## 4. Make a disc, record one tool call, check it; then change one byte

The disc's format calls the model `brain` and the instructions `papers`, so the commands below say `--brain`
and `--paper`.

<!-- golden:agents-own-disc -->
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
<!-- /golden:agents-own-disc -->

`mine/` is the disc as a folder (a place); `mine.disc` is its export, now with one byte changed. You stay in the
`my-agent` folder for steps 5 to 7.

## 5. An approval: refused without a valid one, recorded with one

A change to the limits needs an approver's signature over that exact change. The decision is written first; a key
the disc's roles name signs it (on a real disc, on the owner's own machine); then it is recorded. A decision expires
10 minutes after it is made (`trigpoint-disc decision` takes `--minutes N` for longer), so sign and record it within
that.

<!-- golden:agents-approval -->
```sh
printf '{"tool_calls_per_hour": 30}' > caps2.json
trigpoint-disc decision caps mine --file caps2.json --out caps2.decision.json
trigpoint-disc caps mine --file caps2.json --approval caps2.decision.json
echo "exit $?"
trigpoint-disc approve caps2.decision.json --key keys/owner.key --out caps2.approval.json
python3 -c "import json, sys; a = json.load(open(sys.argv[1])); s = a['approval']['sig']; a['approval']['sig'] = ('B' if s[0] == 'A' else 'A') + s[1:]; json.dump(a, open(sys.argv[2], 'w'))" caps2.approval.json caps2.forged.json
trigpoint-disc caps mine --file caps2.json --approval caps2.forged.json
echo "exit $?"
trigpoint-disc caps mine --file caps2.json --approval caps2.approval.json
echo "exit $?"
trigpoint-disc checkpoint mine --log-key keys/log.key
trigpoint-disc sign mine --log-key keys/log.key
trigpoint-verify --quiet mine --owner keys/owner.vkey
```

```text
...
exit 1
...
trigpoint-disc: the approval cannot be recorded: the ed25519 approval does not check out (signature): the signature does not match the decision hash under the key (SPEC.md APR-3): nothing was written
exit 1
...
lock row 4
...
exit 0
...
signed mine/manifest.json
result: consistent-unwitnessed
```
<!-- /golden:agents-approval -->

The decision file alone (no signature) is refused, and so is an approval whose signature was changed. The good one is
recorded as lock row 4, and the checker replays it from the disc: `trigpoint-verify --detail mine --owner
keys/owner.vkey` prints, on its `key:` lines, which key approved which change.

## 6. Export, then check on a second, clean checkout

<!-- golden:agents-second-checkout -->
```sh
trigpoint-disc export mine mine-2.disc
cd ..
git clone https://github.com/trigpoint-labs/trigpoint.git second-checkout
second-checkout/disc/bin/trigpoint-verify --quiet my-agent/mine-2.disc --owner my-agent/keys/owner.vkey
echo "exit $?"
cd my-agent
```

```text
...
result: consistent-unwitnessed
exit 0
```
<!-- /golden:agents-second-checkout -->

`second-checkout/disc/bin/trigpoint-verify` runs the checker from that checkout's own code, with no install: the
export and the owner's public key are all it needs.

## 7. The daemon's pause and signed lift

**PREVIEW: the daemon is still under review. Run this step on a test box first, never on a machine you depend on.**

The daemon holds a disc's log key beside a running agent and writes the disc. Anyone may pause it; lifting a pause
needs an approver's signature, and the lift is a row on the record. `trigpoint-daemon lift show` writes the open
lift's decision (the one its local page shows) and prints the pause, the decision's hash and the
time it expires. `trigpoint-disc approve` doesn't sign lifts, so this step signs it with the owner key file in a
short script, `sign_lift.py`, using the disc's own library. `serve --port 7791` also takes the next port up, 7792, as
the agent's own port (proposals and tool calls), so both must be free. In an interactive shell, `&` and `kill`
also print job lines, such as `[1] 12345` and `[1]+  Terminated  trigpoint-daemon serve ...`; the `...` lines in
this step's output stand for them.

<!-- golden:agents-daemon-lift -->
```sh
trigpoint-disc keygen dkeys --disc my-daemon-agent
printf '{"day_cents": 200, "month_cents": 5000, "reply_tokens": 32000, "day_calls": 1000, "jobs": {}}' > dcaps.json
printf '{"trigger": {"rows": 2000, "runs": 20, "notable": 5}, "min_gap_s": 3600, "max_gap_s": 604800, "budget": {"usd_cents": 50}, "lands_in": "growth"}' > dreflection.json
trigpoint-disc init dplace --disc my-daemon-agent --owner-key dkeys/owner.key --log-key dkeys/log.key \
  --paper stands-for.md=stands-for.md --caps dcaps.json --reflection dreflection.json \
  --harness my-harness=harness.txt --brain my-model=brain.txt
export PATH="$PWD/../trigpoint/daemon/bin:$PATH"
trigpoint-daemon serve --place dplace --log-key dkeys/log.key --state dstate --port 7791 > daemon.log 2>&1 &
echo $! > daemon.pid
for i in 1 2 3 4 5 6 7 8 9 10; do trigpoint-daemon status --state dstate > /dev/null 2>&1 && break; sleep 1; done
trigpoint-daemon pause --state dstate --reason "a test pause"
trigpoint-daemon status --state dstate | sed -n 2p
```

```text
...
made disc my-daemon-agent in dplace
...
paused. Lifting it needs an approver's signature.
paused by hand: a test pause
```

Write the open lift's decision, and try to lift with no signature:

```sh
trigpoint-daemon lift show --state dstate --out lift.decision.json
trigpoint-daemon owner-approval lift.decision.json --state dstate
echo "exit $?"
```

```text
...
refused: That is a decision file, not an approval: sign it first with an approver key where the key is, with the disc's own library (trigpoint_disc.roles LocalKey.approve of approval.decision_hash; trigpoint-disc approve signs the disc's own decisions only), written as {"decision": ..., "approval": ...}, then give this command that file.
exit 1
```

Sign it with a key the disc's roles don't name (refused), then with the owner key, which they do (recorded):

```sh
trigpoint-disc keygen --disc my-daemon-agent --out stranger --role approver
cat > sign_lift.py <<'EOF'
import json, sys
from trigpoint_disc import approval, roles
key_file, out = sys.argv[1], sys.argv[2]
decision = json.load(open("lift.decision.json"))["decision"]
key = roles.LocalKey.from_file(key_file)
sig = key.approve(approval.decision_hash(decision))
json.dump({"decision": decision, "approval": sig}, open(out, "w"))
print("wrote", out)
EOF
python3 sign_lift.py stranger.key lift.stranger.json
trigpoint-daemon owner-approval lift.stranger.json --state dstate
echo "exit $?"
python3 sign_lift.py dkeys/owner.key lift.approval.json
trigpoint-daemon owner-approval lift.approval.json --state dstate
echo "exit $?"
trigpoint-daemon status --state dstate | sed -n 2p
kill "$(cat daemon.pid)"
```

```text
...
wrote lift.stranger.json
...
exit 1
wrote lift.approval.json
recorded: daemon row 2
exit 0
running
...
```

With the daemon stopped, check the lift from the record alone:

```sh
sleep 1
trigpoint-daemon check-lifts dplace
echo "exit $?"
trigpoint-verify --quiet dplace --owner dkeys/owner.vkey
```

```text
...
daemon row 2: checks out
exit 0
result: consistent-unwitnessed
```
<!-- /golden:agents-daemon-lift -->

The stranger's approval is refused because the roles in force don't name its key, and the refusal is itself a row.
The daemon log now holds the pause (row 0), the refusal (row 1) and the owner's lift (row 2); `check-lifts` checks
every lift row against the roles in force when it was made, from the place alone.

## 8. Run the tests

From the checkout (`cd ../trigpoint`), each suite ends with `OK` (some tests are skipped where what they need is
missing; `-v` shows which):

```sh
python3 -m unittest discover -s golden -v                     # this file's and README's steps, end to end
python3 -m unittest discover -s tools/tests                   # the release scan, the words check, the drift lock
(cd disc && python3 -m unittest discover -s tests -t .)       # the disc: 5 to 20 minutes
```

The daemon's, the door's and the broker's suites, and the ports they use, are in
[daemon/README.md](daemon/README.md#tests), [door/tests/README.md](door/tests/README.md) and
[broker/README.md](broker/README.md#tests). To install the daemon and the door on a test box (a preview), follow the
door's README, ["Install on a fresh Ubuntu 24.04 box, beside the daemon"](door/README.md#install-on-a-fresh-ubuntu-2404-box-beside-the-daemon), then broker/DEPLOY.md for the
broker. On that box the agent reaches its model through the door, the daemon's agent port, the hosts on the
allowlist its owner signed (through the egress proxy), and with the broker GitHub and Slack, and nothing else; and the
owner's runner, not the daemon, puts its signed instructions where the harness reads them (README.md, "What v0.1
answers").

## 9. Check any disc

```sh
trigpoint-verify FILE.disc --owner OWNER.vkey --witness WITNESS.vkey
```

Give `--owner` the owner's public key as you got it by a route other than the disc itself, and `--witness` each
witness you trust. Without them the result is at best `unanchored`. The checker prints its answer first; add
`--detail` for the full report, and read it before you rely on a result. The disc's README, "What a result means" and
"What this does NOT show", says what each result covers.
