# Trigpoint daemon v0.1: what it does and the decisions behind it

**PREVIEW.** This release ships the daemon as a preview (run it on a test box first). The tool broker this spec
names (D17 and the broker's routes) ships in this release as a preview too (`broker/`). The door is the part of the
daemon that holds the model key; it ships in this release's `door/` folder (it has no repository of its own).

The daemon is the part around the disc: the lock and the witness. It holds the disc's log key and writes the
disc's logs. It never holds an owner key and never makes an approval. It shows decisions to the owner on two
surfaces (the local page and the phone page), records the approvals they return, and enforces the limits the
owner set.

Where this text and the disc's SPEC.md differ, SPEC.md wins. This text adds nothing to the disc format.

## 1. Words

- **Owner key**: a key the disc's roles name as an owner. It approves roles statements (who may approve). It is
  kept off the agent's machine.
- **Approver key**: a key the roles name as an approver. It approves changes and growth decisions. In v0.1 it is a
  passkey: one on this computer's local page, one per paired phone.
- **Log key**: the disc's log key. The daemon holds it, signs checkpoints and the manifest with it, and nothing
  else (SPEC ROLE-4, ROLE-7).
- **Surface**: where the owner sees a decision: the local page, the phone page, or the command line.
- **The daemon log**: a log of the disc named `daemon`. The format leaves its rows free (SPEC LOG-2); the daemon
  writes its own events there.

## 2. Decisions

**D1. Decision objects are built by the disc's code, never by hand.** For every decision the daemon calls the
disc's writer with a `Propose` (SPEC 11, `trigpoint-disc decision`), which returns the decision object without
writing. The daemon keeps it open until it expires, is used, or is overtaken. The surface shows its fields and the
content its digests name, recomputes the decision hash from the object (JCS, SHA-256) and the content digest from
the text it shows, and asks for the passkey only when both match. The approval comes back as a WebAuthn assertion
and is recorded through the disc's writer as `Given`, exactly as made (SPEC APR-16).

**D2. Declines are approved like accepts** (SPEC GROW-3): a decline needs Touch ID or Face ID too.

**D3. Overtaken.** A decision binds its place (`after_row`). If another row of its log lands first, the writer
refuses it; the daemon records the refusal and the surface says: "Something else happened first. Look again and
approve." It never shows an error for this.

**D4. Lifts are not disc decisions.** Pausing needs no signature. Lifting needs an approver's signature over a
**lift object**:

    {"v": 1, "agent": <the disc's agent value>, "item": "lift", "action": "approve", "target": "latch",
     "pause_row": <digest of the pause row it lifts>, "lock_row": <digest of the lock log's last row>,
     "issued_at": <time>, "expires_at": <time>, "nonce": <16 to 128 of A-Z a-z 0-9 _ ->}

The approval is in the form of SPEC section 11 (an approval of the lift object's hash, by a key the roles as of its
`lock_row` name as an approver), checked with the disc's approval code. A lift binds the pause it lifts and the roles
it is judged by: a new lock row overtakes it; other rows of the daemon log (a refusal, a run) do not. The `lift` row
in the daemon log holds the lift object and its approval. Anyone holding the disc, a place or an exported `.disc`
file, can check every lift with `trigpoint-daemon check-lifts`: approved by an approver of the roles in force when it
was recorded, lifting the pause then in force, its nonce used once, recorded before it expired. `trigpoint-verify` does
not check lifts, because the format leaves the daemon log's rows free. This keeps the disc format unchanged.

A lift of a limit's pause waives that limit for the rest of its period (the day, the month, or the run): lifting says
"let it go past this time", until the period ends or the owner signs new limits, whichever comes first (the owner's
latest word on the limits holds at once: a lift waives only a pause recorded after the last signed limits change, so a
limit the owner signs after the pause is never waived by lifting it). Both surfaces say so before the owner signs the lift. What they show of the pause (its
reason, and what lifting waives) is read from the pause row itself, sent with the lift object; each page checks that
row's digest is the lift's `pause_row` before it shows it or signs. To change the limit itself, sign a
caps change (D10).

**D5. Refusals are rows.** A refused approval (already used, expired, overtaken, unknown key, does not hold) is a
`refused` row in the daemon log: what was refused, a short reason code, the decision hash, the surface. Digests and
labels only, never content. A message from a phone that doesn't open, or isn't signed by the phone's own key, is
counted, never a row: anyone who knows a mailbox ID can drop junk into it, and junk must not grow the disc. A hash that
isn't 64 lowercase hex digits is refused with no row. A decision overtaken by a newer one for the same thing stays
known for an hour after it expires, so its approval is refused as expired or overtaken, never as unknown. One phone's
refusals are rows up to 20 an hour; past that they are counted, and the count is one `refused` row
(`more-from-device`, with the number) when the hour ends, so a lost phone sending again and again can't fill the record.

**D6. The owner key registers approvers.** Adding or removing an approver is a roles statement, approved by an
owner key (SPEC ROLE-5). The daemon writes the decision (`trigpoint-daemon approvers` writes a fresh one for each
passkey waiting); the owner approves it where the owner key is (`trigpoint-disc approve FILE --key owner.key` on
another machine in v0.1; the Mac signing box later); the daemon records it (`trigpoint-daemon owner-approval`). A
roles decision is open for an hour and is kept over a restart, expiring when it would have. A phone that has passed
the 6-digit match is **paired but not yet an approver** until that roles row is recorded. The local page says so.
Unpairing a phone whose passkey is still waiting withdraws every roles decision that would add it, and its decision
file: an owner's approval of it is then refused as not open. Every approver-change file names the keys it adds and
removes (kind, fingerprint, label) and the approvers it leaves, and carries the roles statement itself, whose digest
is the decision's `after_sha256`, and the roles statement in force before it, whose digest is its `before_sha256`:
`trigpoint-daemon check-decision FILE`, on the owner key's machine, checks both digests, works out the approvers added
and removed from the two statements (not from the daemon's own list), says the owners and the log key are unchanged,
and fails if anything but the approvers changes, so the owner signs knowing exactly which keys it trusts, not on the daemon's word; the pages and `approvers` list each waiting change,
additions and removals alike, with its file, and `approvers` makes each one fresh. Each roles row overtakes any other roles decision
still open; the daemon makes those again from the roles now in force and rewrites their files in place. An unpaired
phone's mailbox is still read for 7 days:
an approval it sends is a `refused` row (`unpaired`), and it is told again that it is unpaired, until that lands. Decision files go once they are recorded or expired.

**D7. The envelope** is ephemeral X25519, then HKDF-SHA256 (salt `epk ‖ recipient_pub`, info
`trigpoint-envelope-v1`), then XChaCha20-Poly1305 (IETF), a 24-byte random nonce, wire form
`{"v":1,"epk","n","ct"}` in base64url. Not libsodium's `crypto_box`. Test vectors: `handoff/vectors.json`.

**D7b. Pairing commits before it reveals.** The QR carries the daemon's pairing key, its mailbox, and a commitment
c = SHA-256("trigpoint-commit" ‖ daemon key ‖ Nd) to a random Nd. The phone sends its key, a random Np and a passkey
made over SHA-256("trigpoint-pair" ‖ daemon key ‖ phone key ‖ Np ‖ c). Only then does the daemon reveal Nd; the
phone checks it against c. Both show SHA-256("trigpoint-code" ‖ daemon key ‖ phone key ‖ Nd ‖ Np), first 8 bytes,
mod 10^6. Someone who swapped the QR fixed their own value before seeing the phone's, so they can't grind a match:
one chance in a million, and a failed pairing shows.

**D7c. Each side signs what it sends.** The phone signs every message with its own Ed25519 key, sent at pairing,
with a time and a nonce (10 minutes, once). The daemon signs every message to the phone with the key of the mailbox
the QR named, with a time and a number that only grows (numbered and dropped in one step, so they reach the relay in
order); the phone drops any message whose number isn't above the last it took. A result names the request it
answers (`re`, the request's nonce), and the phone takes only the result for what it just sent. Neither takes a
message it can't check came from the other. A pairing's mailbox takes junk the same way: it is skipped, and the
pairing goes on waiting.

**D8. Mailbox IDs are self-certifying**: base64url(SHA-256(the mailbox owner's Ed25519 public key)[:16]). Collect,
ack and listen are signed over `"<METHOD> /m/<id> <arg> <unix s>"`, with a 5-minute window. Anyone with the ID may
drop; only the key holder may collect, and only a signed collect counts against a mailbox's rate. A collect answers
with envelopes up to 256 KB (at least one), so one large drop never cuts an answer.

**D9. The phone's Done screen tells the truth.** An approval that sat in the relay and was overtaken or expired
says so, with "Look again". The phone never shows a stale "done".

**D10. The owner sets the limits, as the disc's caps.** The limits are `lock/caps.json`. They change only through
an approved `change` of `caps` (SPEC 11.1), so the agent can never change them and the owner signs every change.
The caps the daemon reads:

| cap | default | what it limits |
|---|---|---|
| `day_cents` | 500 | model spend per UTC day, all jobs, in US cents |
| `month_cents` | 10000 | model spend per UTC month, in US cents |
| `reply_tokens` | 32000 | output tokens a single reply may ask for |
| `day_calls` | 1000 | model calls per UTC day |
| `jobs` | `{}` | per job: `models` (the models it may use), and `run_cents`, `run_calls`, `run_s` once set |

Money is in whole US cents because the disc's JSON holds integers only (SPEC JCS-3). A cap the daemon does not know
is kept and ignored. A default the disc's caps don't name is held but not signed, and every surface (the local page,
the phone, `status`) marks it so;
while the day limit is unsigned, the Limits page offers two to start with: 200 ("careful") and 500 ("working").

**D11. Jobs and runs.** Every run belongs to a declared job and is marked by the job's runner, on the owner's
side, with its own token (`runner.token`, which marks runs and does nothing else): `trigpoint-daemon run start JOB`
and `run end JOB`. One run is open at a time. Every call the door forwards counts to the open run, whatever lane it
came in on: the agent can't choose its job. With no run open a call is the `default` job's; the cap `runs_only`
refuses such calls (a `refused:` line; nothing is paused). Two runs are never merged because they were close in time. Every run's end is a `run` row in
the daemon log: its job, spend, calls and seconds, and whether the job was learning.

Every call the door forwards holds an amount and counts one call until its reply settles it with what it cost. The
hold is `call_hold_cents` (default 5), or more: the p95 of what the job's last 50 calls cost. Calls sent together
can pass a limit only by what calls in flight cost past their holds, and the door's own cap on calls in flight
bounds how many there are; a call that never left the door (refused after the check, or the upstream unreachable)
releases its hold; an error reply counts as a call at no cost; a reply the door couldn't read counts at its hold;
and a reply the door cut (too big, too slow) counts at least what the door charges a cut, and pauses, since its
length is not known. A hold not settled in 30 minutes counts as spent at
its hold, and a reply that comes later adds what it cost past that. Limits count what replies cost, what calls in
flight hold, and the call asked about, so calls sent together can't pass a limit together. A reply longer than
`reply_tokens` (a call that named no limit, say) pauses, with the number measured; if a pause is already in force,
it is an `over` row in the daemon log instead.

- A job with no `run_*` caps is **learning**: its runs are held to US$1, 200 calls and 3,600 s. A job with some set
  uses those, and the learning value for any not set.
- After 5 finished runs that made a call the daemon **proposes** limits for it: 3 × the p95 of its runs, with floors of US$0.50,
  40 calls and 600 s. One proposal at a time (waiting, or accepted and not yet put in); after a decline, or once a
  job is learning again, it proposes again after 5 more runs. Accepting it says yes; the change that carries it out
  (SPEC GROW-5) is shown next on the local page and signed the same way. For the daemon's own proposal, that change
  puts the job's run limits into the limits as they are now, so it never undoes another change. Another accepted
  limits proposal is carried out as written, and the page lists every number it changes, undoing included, before it
  is signed. An accepted proposal not yet put in is listed under Needs you (and by `status`) until it is. For an accepted paper proposal the owner writes the paper as it will be (starting from the paper as it
  is), since a proposal's text need not be the new paper (SPEC GROW-5), and signs exactly that text. The proposal is a growth proposal targeting `caps` (SPEC
  GROW-1), so the owner accepts or declines it like any other, and the caps change only through an approved
  change. Nothing tightens on its own.
- A job may use only the models its `models` names. Switching between them needs nothing. A model not named
  pauses the run with a pause line.

**D12. Pause lines.** Every pause is one line: who, which job, what, the number and the limit. For example:
`paused: the trip job used 813 s of its 600 s run limit.` A spend line says what was spent and, apart, what calls
in flight hold: `paused: the trip job would take the day's spend to US$5.05 (US$4.00 spent, US$1.05 held for calls
in flight) of the US$5.00 day limit.` A model pause names the model and the models allowed; a pause by hand is
`paused by hand: <the reason>`. The same line goes to the owner's surfaces and to the agent. The owner's surfaces offer: lift once (a signed lift, D4), change the limit (a signed caps change, D10), keep
paused. Changing the limit: the Limits page changes the four global numbers, and edits every limit (a job's models
and run limits, `runs_only`, `call_hold_cents`) as JSON, shown with each number that changes before it is signed;
the phone points to it. Every pause, by hand or by a limit, sends each paired phone an alert and a sync, from a thread of its own:
no answer to the door or the page waits on the relay, and the door's repeated asks while paused send nothing new.

**D13. What the daemon never does.** It never signs an approval. It never holds an owner key or an approver key.
It never reads the key in an owner's or approver's key file: it reads a key file's name and key ID first, and refuses
any key but the disc's log key before reading the key itself. It never puts content in a push. Everything it writes
in its state folder (0700) is its user's alone (0600), exports included, and the local page's link opens one
session, once. One daemon runs on a state folder at a time; a second start changes nothing in it. A daemon that
stopped between a row and its signature signs that row when it starts, before anything else: a limits or paper
change's row signed with the member it wrote, when that member holds exactly the bytes the row names, and a row cut
part-way by the stop moved out of its log into the state folder (`torn-LOG-TIME.part`, kept), since the call it was
for was never answered. Only while its marker says it was writing; anything else the checker finds is never signed
over. The marker names each log's waiting rows by digest: with no write in flight nothing past them is signed; with
one in flight, at most the three rows a log one write adds (whoever can write the place as the daemon's user can
read its log key too, so this bounds a stop, not that user). No command
reads a key file past its first characters (after any leading whitespace): `check-lifts`, `owner-approval`,
`approval` and `run --token` refuse one by them, and send nothing.

**D15. The command line approves too.** `trigpoint-daemon decision accept|decline ID` shows the proposal and writes
its decision for an approver key held elsewhere (`trigpoint-disc approve`); `trigpoint-daemon put-in ID [--paper FILE]`
writes the change that puts an accepted one in; `trigpoint-daemon approval FILE` records what the approver key writes. It needs no relay and no browser (pass line 10). It approves disc decisions only: a lift is not a
disc decision, and the disc's tool won't sign one, so a pause is lifted on the local page or a phone. (`approval FILE`
records a lift's approval if one is given, a passkey approval made elsewhere; nothing in v0.1 makes one there.)

**D16b. Tokens never travel.** The door, the job's runner and the agent each hold a token of their own
(`door.token`, `runner.token`, `agent.token`), and none is ever sent: each request carries a fresh nonce and an
HMAC-SHA256 under the token of who is asking, the nonce, the path and the body; each nonce is taken once, and starts
with its time (10 digits, then 22 hex): one older than 5 minutes, or made before the daemon started, is refused, so a
request captured before a restart can't be sent again. A count of tokens is asked with `peek`: refused while paused or
unsound, and nothing is held, counted or paused by asking. The daemon
answers with an HMAC of the same nonce and its answer, and the caller takes no answer without it. Whatever else is
listening on the daemon's port (the daemon stopped, something took the port) learns no token and can't say yes: the
door refuses the call. The command line's own token, made fresh at each start in the daemon's folder, is the only one
sent as a header. Text from the agent or a phone is shown on the terminal with its control characters made visible.
The tool hook and the tool broker hold tokens of their own the same way: `tools.token` (the agent's user holds a copy,
for the hook) and `broker.token` (the broker's user alone reads its copy), each taken on its own routes of the agent's
port (`tools/check` and `tools/ask`; `broker/check`, `broker/ask`, `broker/stopped` and `broker/confirm`), and each
answered with a
signature too (D17).

**D16. The place is the daemon's alone.** Only the holder of the log key writes a place (the disc's SPEC 16). The
daemon sets the place 0700 at start and locks it, one daemon to a place. The agent proposes through the daemon
(`POST /api/propose` with its own `agent.token`, or `trigpoint-daemon propose`), on the agent's own port (`--agent-port`,
default the page's port + 1), which serves its proposals and tool calls and nothing else, so the agent's user can be
walled from the page's port (pass line 1; DEPLOY.md says how), 20 proposals an hour at most; the
daemon writes, checkpoints and signs each. Defence in depth, for a place written by anyone else anyway:
- the daemon remembers every file of the place as its own last write left it. Before every call the door asks
  about, before every write and every few seconds, it compares; if anything else changed the place, the disc's own
  checker judges it. Still whole and signed (the owner's own tools, with the log key): taken as it is. Anything else
  (rows not signed, a member changed or deleted, a row whose approval doesn't check out, a roles row no owner approved):
  the place is unsound, nothing more is signed, and every call is refused until the owner looks. Unsound shows on
  every surface (the local page's chip, Today and Limits, the phone, `status`); a pause asked for meanwhile holds in
  the running daemon (it says so). Put back as it was, or finished with the owner's own tools so the checker passes,
  the place is judged again and taken;
- a lift counts only if its approval checks out (`check_lift`), and `check-lifts` trusts no lift in a place that fails
  its checker; a growth accept or decline counts only if its approval checks out; lines that don't parse are no rows;
- the limits are enforced only while `lock/caps.json` is the `to` of the last caps change in the lock log;
- the daemon keeps a marker while its rows wait for their signature; at start it signs unsigned rows only when that
  marker says it stopped mid-write, never rows someone else left;
- a pause the place can't take a row for still holds in the running daemon.
A roles decision is overtaken by a growth decision after its `growth_row`, not by a proposal, as the disc's writer
judges it (SPEC ROLE-8).

**D14. Web push, from the daemon.** A paired phone may send its push subscription, sealed and signed like any
message. The daemon keeps it (state, 0600) and, when something needs the owner (D18 says when), sends one
push at most a minute, from itself (RFC 8291 aes128gcm, VAPID RFC 8292, its VAPID key made once and kept 0600). The
body is the same fixed text for every event (pass line 13); what needs the owner then comes sealed through the relay.
The daemon pushes only to https endpoints at known push services (Apple, Google, Mozilla, Microsoft); the relay never
holds a subscription. A subscription the push service says is gone (404, 410) is dropped.

## 2b. Approvals: changes, not everyday work (the maintainer's decision of 1 Dec 2026)

An owner approves changes to the agent, not its everyday work. What asks the owner is the whole list: a change to the
papers or the limits (its models and tool list among them), lifting a pause, a change of approvers, and a job's first
limits after learning. An everyday model call or tool call inside what the papers allow runs and goes on the record.

**D17. The tool list.** The agent's tools are a `tools` cap in the owner-signed limits (the disc's LOCK-1 names it):
servers, tools, each with its class (read, write, send, delete, pay), the destinations it may touch, and optional
marks (`ask` every time; `outside`: what it returns is outside content; `none`: a call naming no place runs too,
beside those to the listed destinations, which a proposal sets for a tool reached with none; where the tool has an
`ask` list, such a call asks, since nothing shows it doesn't touch a place the owner marked). Whole numbers and plain strings only; the
format is in `trigpoint_daemon/tools.py`. A destination outside the owner's own space (`own`) is named one by one; a
pattern ending in `*` (after `/` or `:`) is allowed only inside it (an `own` entry is one account on one service,
`github:acme`, never a whole service), and matches only a plain destination (no `.` or
`..` segment, no empty segment between two (`github:a//b`), nor first where places start with an account
(`github:/infra`, and `gitlab:`; elsewhere a leading `/` is a path's root, `ssh:/srv/app`), a folder's trailing `/`
kept, nothing escaped). Changing the list is a caps change, so it needs an approval like any limit (pass line
28). A signed list the daemon can't read (signed past the page, in a shape the format refuses) refuses every tool
call and gathers nothing for a proposal; the daemon says so at start (on stderr, so in a service's journal, without
the reason, which can quote signed destinations: J8 item 10), on the Today page and on the Limits page, which says why
(box test B3). The harness hook asks `POST /api/tools/check` with `tools.token`, and the tool broker `POST /api/broker/check`
with `broker.token` (D16b), about each call, naming
every destination the call touches; each is judged, and one outside the list refuses the call, as does naming more
than 20 (refused and recorded like any refusal). A destination longer than 200 characters is refused, never cut. A tool name the list can never hold is refused and
recorded by its digest (50 rows a day, then counted). A tool limit written outside `tools.limits` is refused when
signed: it would do nothing.
Destinations are compared without letter case (`acme/Prod` is `acme/prod`), but for the path inside a GitHub repo
(`github:OWNER/REPO/PATH`), which is compared exactly, as git compares it (`github:acme/site/docs/*` doesn't admit
`DOCS/x`); its owner and repo are compared without letter case, as GitHub compares them (joint review J4 item 7). The
hook keeps a path's case where it builds one from a repo and a path, so a server the harness names `github` is
compared the same way through the hook; a server it names otherwise is compared without letter case, paths included,
as before. `tool-check --to` names a destination as the hook does (`acme/site/Docs/x` keeps `Docs`; J5 item 2). The
signed entries this changed (a GitHub `to` or `ask` entry naming a path with a letter in it: it now admits, or asks
for, that path as written only, so a call to it in another case is judged by the rest of the entry, and runs where
`to` admits it) are said on the Limits page and by `status`, for the owner to re-sign if they meant every case; the
list is never changed without a signature (J5 item 6). Through the hook, GitHub's reads whose content can come from
anywhere in the repo (`get_file_contents`, `list_commits`, `get_file_blame`, and the review comments
`add_comment_to_pending_review` and `add_pull_request_review_comment`, whose path only places them) are judged at the
repo, `github:OWNER/REPO`, as the broker's map judges them; a path that isn't plain is still judged as written, and
matches nothing (J5 item 7); `tool-check --to owner/repo/path` names them at the repo too, as the hook does (J6 item
2). An `ask` entry naming a place inside a repo (`github:acme/site/secret`, `github:acme/site/docs/*`, and `github:acme/site/*`, every path in it: J7 item 3) asks for a call judged at that repo, or wider (its owner), when the call's tool can reach paths its call doesn't name, whatever path it gives (J19 item 1: the third time a list of such tools fell short, J6 item 1 and J18 item 1 before it, so the list is gone). Which tools can is in the broker's map, one field per tool (`reaches_paths`: true or false), decided from the pinned server's source and written by the map's generator (`tools/make_github_map.py`, REACHES_PATHS, with why for each): in GitHub's map the reads judged at the repo, `get_commit` (its patch), `pull_request_read` (its diff and files), `merge_pull_request`, `fork_repository`, `create_branch`, `update_pull_request_branch`, the file writes and the review comments placed by path are true; `issue_read`, `list_issues` and the other tools whose answer holds no file of the repo are false; Slack's are all false. A tool the map doesn't mark, a server whose map has no such field, and any map the daemon can't read whole at the hash the broker pinned count as reaching, so the call asks: the daemon reads `/opt/trigpoint-broker/maps/SERVER.json` (`TRIGPOINT_MAPS` moves the folder) and believes it only while its sha256 is the one the broker pinned: the broker says its pinned maps' sha256, and whether each pin holds, on its own route (`broker/maps`, broker.token) when it starts, after each pin and whenever that changes, and sends the hash with each check too (`map_sha256`); both are kept in the daemon's state across restarts (J22 BX-M1). A map edited by hand after the pin makes every tool reaching. Both routes judge so. A write or a delete at a path inside a repo asks when an `ask` entry names that path or a place under it: a blob at a folder's path replaces the folder whole (J18 item 1). A `to` entry naming a place inside a repo admits none of the calls judged at the repo (only the repo, or a pattern above it, does). The Limits page and `status` say, for each signed `ask` entry naming a place inside a repo, which tools it catches (every tool that reaches paths, at its repo; the writes at its path), and of each such `to` entry that it admits none of the repo's reads, for the owner to re-sign; the list is never changed without a signature. They say only what judge does with what the daemon holds now (J22 BX-M1, the third time this wording guessed: J20 item 1, J21 fix L2): before the broker has ever told the daemon a pinned map (a new install whose broker hasn't started yet), what judge does for a call judged at the repo and for one judged at a path, and that which applies is known once the broker starts; where the broker said its pin for the server doesn't hold (an upgrade that changed the map, before the owner pins again), that the broker refuses every call to it until the owner pins again; where the map in `/opt/trigpoint-broker/maps` isn't the one the broker pinned, or can't be read by the daemon, that it isn't known until the two match (every tool counts as reaching meanwhile); a tool the pinned map doesn't name is said to be so (J20 item 1). The hook gathers them from the tool's
input: the usual fields (repo, owner, organization, channel, to, cc, bcc, recipients, url, phone, team, project...),
any field whose name ends like one (`target_repository`, `notify_email`, `callback_url`...), and any value that is an address or wholly a URL (prose with a link in it is not a destination), at any depth and in
any list under any name, field names read in any case (`targetRepository` is `target_repository`), objects and lists under those
fields included, with anything but printable ASCII written as `%XX` so it matches nothing the owner named. A file in a repo is part of that repo's destination (`github:acme/site/readme.md`), so the repo's pattern covers
it, and a repo named one by one (`github:upstream/lib`) covers its own files; a file named anywhere in a repo's call
(`files[].path` in a push) is in that repo. A channel written `#general` is the channel `general`. A URL is read as a browser reads it (leading controls and inner tabs dropped, a special scheme
with one slash or none, a bare host, a trailing dot and a port dropped), and an IPv4 host in any of its spellings
(2852039166, 0xa9fea9fe, 127.1) is named in dotted form; one whose host the browser and Python's parsers could read
differently (a backslash, a user part) or that isn't a host at all is marked so it is never plain: it matches no host
the owner named, a `to` list refuses it and an `ask` list asks. An owner and repo named as a pair under any prefix
(`parent_owner` and `parent_repo`) are one repo; a project named by one field (`project_id`, `project`, `repository`,
`repo`) holds the paths the call names, as a repo does. **What the hook can't see:** a date or time under a
destination's name (`to: "2026-12-03T10:00"`, a range's end) is taken for what it is, not a place, except under a
path's name; a tool that names a place in a field none of those names fits (a bare `id`, a `head` branch in another
fork) is judged only on what was found; and a tool that acts on a place its input doesn't name, or ignores a place
field for some of its methods, is judged on the fields it sends, not on where it acts. Known cases: GitHub's
`pull_request_review_write` resolving a thread and `discussion_comment_write` editing by node ID, Gmail's send of a
draft (the draft's recipients, not `to`), Calendar's update, delete and respond (attendees named only by the event),
Drive's share by permission, and a browser tool acting on the page already open. Claude Code's own MCP resource
tools (ReadMcpResourceTool, ListMcpResourcesTool) are judged as the server's read_resource and list_resources; a
skill an MCP server serves, run through the Skill tool, isn't (a skill's name doesn't say which server serves it):
the shell is denied, and a skill's own commands are the harness's to judge. The setup page suggests "ask every
time" for those; mark such a tool so, or leave it off the list, or put its server behind the tool broker, which knows
each mapped tool's own fields (below).
An ask list lists names: another name for the same place (an IP for a host, a wildcard DNS name, a repo's
old name) is a different name, so an ask list asks for the names it lists and their spellings, while a `to` list
refuses every name it doesn't list. Destinations are compared without letter case, paths included, but for the path
inside a GitHub repo (above). An
input over 2 MiB, or one the hook can't read (not JSON, cut short), is refused. The hook's own marks for a call it
couldn't judge are never proposed. The daemon signs its answers to the hook, over the hook's nonce, the digest of the request it answers and the
answer, with its own answer key (`answer.key`, read by the daemon only); the hook
checks them with the public half (`answer.pub`, written into the hook's command by `harness-settings`), so the agent,
which holds a copy of `tools.token`, can't answer in the daemon's place when it is down; a hook with no answer key
blocks every call. A body over 300 KB is read only after an HMAC of its length proves the token, and two at most are handled at once,
from reading to answer; a third is answered 503, and its caller waits for a place, up to 30 seconds (the hook then
blocks the call, saying why; the tool broker records it refused, `busy`). A tool marked to ask for some destinations asks too for a destination it can't show isn't one of them (not plain:
another spelling of a host, the hook's "couldn't judge" mark); a host's trailing dot and a repo's `.git` are dropped.
For GitHub the daemon names every destination so, whoever sends it (the hook or the broker): a repo's trailing
`.git`, in any letter case and again while one is left, is dropped (`github:acme/Prod.GIT` is `github:acme/prod`), and
a trailing `/` after the repo is the repo itself, so an `ask` or `to` entry naming a repo meets every spelling GitHub
reads as it (J7 item 1); the hook writes a `/` inside a GitHub owner or repo field (but a repo's trailing one) as
`%2F`, since GitHub's server puts both into its URL's path as given (`repo: "site/contents/x"` reads in `site`): such
a place is never plain. Spaces, `%` and characters outside printable ASCII are never plain either, nor is a GitHub owner
or repo with a trailing `.` (`prod.`, `prod.git.`: which repo GitHub reads it as isn't known), so a `to` list refuses
it, an `ask` list asks, and no list can sign it (J8 item 8). Signed entries whose meaning changed when GitHub's places
began to be named so (`github:acme/prod.git` now means `github:acme/prod`) are said on the Limits page and by
`status`, for the owner to re-sign; the list is never changed without a signature (J8 low FR-L3). A refused write at a
path inside a GitHub repo (not one of the repo-wide reads) is proposed at the path's folder
(`github:acme/site/.github/workflows`, which covers its own files), never at the bare repo, which would admit every
path in it; a file at the repo's top is proposed as itself (J8 item 7). The hook names GitHub's `push_files` at each
of its files' paths and never at the bare repo, as the broker's map does (J9 item 4: places are named the same
whoever sends them). Each path of GitHub's path-judged writes (`push_files`, `create_or_update_file`, `delete_file`)
is named inside the call's own owner/repo whatever characters it holds (`@`, `:`, an address, a URL), never as a place
of its own, exactly as the broker's map names `{+path}`; a path the map refuses (empty, only `/`, an empty, `.` or `..`
segment, a character outside printable ASCII or one of `\ % ? # *`), `files` that aren't a list of objects, or a file
giving a key its schema doesn't name (its own `owner` or `repo`) is the mark `hook:a-path-the-broker-refuses`,
refused under any list (J10 item 1; the broker's tests cross-check every spelling). The hook also applies the
broker's GitHub map's other rules (J11 fix reviewer L5): a call that pays (the Copilot tools, a body that mentions
Copilot, a Copilot reviewer or assignee), one that acts where it doesn't say (`allow_symlink_write`, review threads,
`add` sub-issues, `update_pull_request_branch`), one in the login's own account (`fork_repository`,
`create_repository` without `organization`), `parent_owner` without `parent_repo`, and an account named alone that
isn't plain is a mark, refused under any list; `ui_get`'s `issue_types` names the owner; a fork or a new repo names
its new place. Over every served tool, whatever the hook would let run the broker would too (the broker's
tests/test_review_j11.py). The hook passes a call on to the broker unjudged only while no other managed server's
name, as Claude Code writes it (every character but a letter, a digit, _ and - made _), makes its tools read as the
broker's (J12 item 3). Where the broker's map says a tool writes, sends or deletes and the owner's signed entry calls
it a read, the call is judged as the map's class (never `any`, and counted as a write): the signed list is never
changed (J12 generalist L4), at a held call's confirm as at its first check (J13 generalist L8). The guard counts a
name as Claude Code does (its regex works on UTF-16 units: an emoji is two), and any character but a letter, a digit
or - right after "trigpoint" is a clash (J13 fix reviewer L1). A call the broker stopped for its fields or places,
made again with another input, is a new refusal, never "refused again" (J13 generalist L4); the broker sends the
input's digest for those refusals too (J14 item 7). A server down at the broker passes, as busy and checking do: the
agent is told to make the call again, never that its line of work ends (J14 generalist L5). A send or a delete the
map knows of, signed as a write, is judged as the map's class too, so a send is counted against sends_per_run (J14
generalist L8). The agent's run is failed (agent-run's exit 3) when the result its harness ended with is one of the
door's refusals, by their fixed openings, or an API error; the agent's own words never fail it, and anything else in
the harness's output (a second line, text around its result) fails it, so a process the agent left running can make
a run fail, never make a refused one read as done (J14 item 1). A run is good only if every judge says good (J16):
anything in the agent's unit can be reached by the agent's user, so the unit's end can fail a run but never make one
good on its own; the runner reads, as root, both the unit's end (Result=success, its main process exited 0, and ran
between the run's start and its end, as root noted it at the unit's stop: systemd forgets a unit that ended well) and the door's own record (deploy/agent-verdict: the door's chained event log,
checked with the door's own code). Any refusal row of the agent's, whatever its lane, in the run or in the door's
refusal-quota window before it (its length read from the door's pinned source, plus 1 s) fails the run: the door
writes at most 20 refusal rows per agent in each window, so a flood just before the run could hide the harness's own
refusal (J16 item 1). The door's record can't tell the harness's calls from a process the agent
left in its unit, so its part judges only what the door can prove (J18 item 2): a refusal (3); its watch (7: a second
seat or a seat moved, the sensor's pause or would_pause, a model that isn't the sealed brain, a reply it couldn't
check); no call answered (4: J16 item 2). Upstream failures and calls it couldn't settle or hand back aren't its
part (real Claude Code leaves them in runs it recovered from); whether the harness ended on an API error, or on a call
it gave up on, is the unit's end alone (6), and DEPLOY says what rests on that. The runner waits out the door's quota window between runs, and gives up on a
run past the unit's run time limit (RuntimeMaxSec=, two hours by default, the owner's to set: J17). The
log is read in constant memory, only what is new since the last verdict checked, the part checked before checked
byte for byte by its kept SHA-256 (J16 rig R1), up to the row the door's head names, read first (J16 low L1). An API error is
read by is_error, never by the result's words (J15 item 6). An ask is marked stopped only by the request id of the broker call that took
its allow: an identical call that shared it never ran it (J15 item 2). Each ask on the owner's page says which route made
it, the hook or the broker (J12 generalist L3). A call
refused because the signed list can't be read is told only that, never the reason, which can quote signed
destinations and the owner's spaces (J9 item 9).
The hook blocks the call (exit 2, whatever goes wrong inside it) whenever the daemon doesn't answer "ran":
refused, paused, not reachable, a fault, or an answer that isn't the daemon's. With no run open, the per-run limits count by the day,
and `runs_only` refuses tool calls outside a run (rows bounded like any refusal: the same call again, and past 50 in
a day, counted); such a call is the default job's, as a model call is (D11). A read
tool may be marked `any`: it reads anywhere (the public web, for a reader), and new places read never count as a run of
new destinations, which counts writes, sends and deletes (a path written inside a GitHub repo counts at its repo:
a push of six new files under a listed folder is one new place, not six, J11 item 1):
- inside the list: it runs, and is a row of the `calls` log (pass line 25);
- tried while the agent is paused (inside review H1, 11 Dec): refused, and a `refused` row with `why: paused` once
  per distinct call per pause (50 at most a pause); the same call again, and calls past 50, are counted, and the count
  is one `refused-count` row (`period: pause:<the pause row>`, `ended: lifted` or `kept`) when the owner lifts or
  keeps the pause. The same holds for a model call the door asks about while paused (a `model` row);
- every model call the door made is a `model` row (`verdict: ran`, the model, the job, `usd_micros`), and each of the
  door's own refusals is a `door` row (its kind from a fixed list and a digest of its details, never the details),
  told by the door on its own route (`door/refused`), the same refusal again counted (inside H2); the daemon's own
  refusals before any gate (a path the agent's port doesn't serve, a token that isn't the route's) and any other
  refusal on the agent's port that isn't a row already (a proposal the disc refuses, a body that isn't JSON) are a
  `probe` row, the first of each kind a day, the rest a day's `refused-count` row (`why: probe`; inside M1);
- an unlisted tool or destination: refused and a row, never held for an approval; the line says why and that the
  agent can propose it in its papers (pass line 26). The same refused call again in a run ends that line of work
  quietly ("refused again"), and refused calls never count toward a burst. The same refused call again, and refused
  calls past 50 in a run, are counted and not each written: the count is on the run's row (`refused_counted`), or a
  `refused-count` row for the day with no run open. Calls-log rows name destinations by keyed digests (`to_hmac`, under a key only the daemon's state holds, so an
  address can't be guessed back from the record), never as written: people's addresses don't go into the signed
  record (D5); the daemon's own state
  keeps the destinations it has seen, for the owner's pages. Paying is refused on every call in v0 and is never proposed;
- the calls refused in a run make one "add these?" proposal at its end, a caps proposal the daemon writes with a one-line summary (pass line 29); calls refused with no run open make one at
  the digest hour, once a day. Its signed text names each destination by its keyed digest; the owner's pages show
  them in full, and the destinations enter the signed record only in the limits the owner signs to put it in. One waits at a time; later refusals wait with the next. Each tool is proposed as a send, never as the class the agent claims (a claimed delete included), so the owner decides what only
  reads; a tool the owner says nothing of when choosing others stays a send. Accepted, what it
  added is put in on the tool list as it then is, and nothing else from its copy of the list. With no list yet, a new agent's first run gathers everything it reaches for and the
  daemon proposes the whole list in one go: starting is one proposal (accepted, then put in, as every limits change).
  What the owner says no to (a declined proposal, or one accepted and then closed with nothing put in, unless closed
  because it couldn't be put in) rests a week from the owner's no: those tools and places (a tool the list doesn't
  have, at any place, while it still doesn't) aren't proposed again before then; the agent's line and the owner's
  decline and close screens say so, so one refused tool doesn't come back to the owner after every run (proposed
  Amendment 10, waiting for the owner);
- a tool marked ask every time: an ask under Needs you, pushed at once. The approval is a `call:<id>` decision that
  binds the lock row and expires in ten minutes, like a lift, recorded as a `call` row; no answer is no (an
  `ask-answered` row says so), and an ask the agent was told no to can't be approved after. An ask whose caller stopped waiting (its own wait ran out and it
  said so, or nothing has looked after the ask for 45 seconds) closes the same way, with an `ask-answered` row. The decision names the destinations by the digest of the list the surfaces show, salted with a salt the daemon
  makes from its own key and sends the surfaces with the ask (never into the record), and each surface checks it; the
  input's digest is salted the same way, so neither can be guessed back from the record. The same call while its ask waits shares it (one push). More than `asks_per_run` different asks (default 5; the same call again shares its ask and isn't counted
  twice) pause instead, and a lift never waives that limit. The hook sends the call's whole
input: the daemon makes the digest the ask binds and what the owner is shown from it (the page shows it whole up to 256 KB, the phone its first 4,000 characters, marked when cut; an input
too long for the page says so, and that the owner should say no if what is shown doesn't tell them what it does), so an approval is for the call that runs; a caller that sends no
input is shown none. The ids `limits-...` and `tools-...` are the daemon's own: the agent can't take one. Nothing asks unless the owner marked it (pass line 30);
- bursts pause once instead of asking call by call: tool calls a minute, sends a run (fewer after the run read outside content: a read
  outside the owner's own space, a read tool marked `any`, a read that names no place (a search), or one marked
  `outside`; a send marked ask every time counts when the owner's allow releases it, against the same caps: one past
  them pauses and doesn't run, and a broker's allowed send it stops before sending is taken back; outside review H1),
  the same call with the same input again and again, and a run of destinations never reached
  before (the `limits` of the tools block). Each is a pause line naming the job, the number and the limit. After a lift, a
  minute's burst counts only the calls since the lift, so a lift lets the agent go on.
Calls-log rows are signed within five minutes or at 500 rows (and at a clean stop, an export and a check of the
record), many to a checkpoint, so a busy run doesn't wait on a signature per call. A signing reads every member of
the place, so its cost grows with the place: the daemon keeps the signature checks that passed in its own state
(`checked.bin`, digests only, with a MAC keyed from the log key) so its first signing after a start doesn't check
every checkpoint again, and a clean stop leaves a note (`left.fp`, MACed the same way) so the next start can skip the
disc's whole checker when the place is exactly as it was left. A start after any other stop runs the whole checker. Each signing adds members to the place for good, and a disc holds at most
100,000 (the disc's MEM-7): past 90% of that the agent's calls are refused, so the owner's approvals, lifts and an
export can still be recorded, and Today and `status` say to start the agent on a new disc. Not built: rolling an
agent onto a new disc, or compacting an old one's checkpoints (a disc format decision). `trigpoint-daemon harness-settings` prints Claude Code managed settings (installed root-owned, where the agent's user
can't change them, with `allowManagedHooksOnly`, so the agent can't take the gate out of its own settings) that allow
what the list allows and run `tool-hook` before each MCP call (`onFailure: block`, with the agent's own copy of `tools.token` on the agent's port),
so Trigpoint's list is the only gate for MCP tools and the owner is never asked twice; the harness's built-in tools stay
under its own permissions. An ask shows the start of the call's input, and its approval binds the input's digest. The
Limits page shows the tool list and the tool limits held by default (marked not signed), and suggests "ask every
time" only for deleting and sends (paying is refused outright); it never switches it on: one tap shows the change to sign.

**The tool broker** (the `trigpoint-broker` program, in this release's `broker/` folder) holds the services' logins under its own
user, runs their MCP servers, and serves the agent one MCP server on the loopback, named `trigpoint` in the harness;
the agent's user then reads no service's credential. It asks about every call on its own route,
`POST /api/broker/check` with `broker.token` (the daemon makes it in its folder; root copies it for the broker's user
only), sending the call's whole input, the destinations its tool map names from the tool's own schema, and the tool's
class from the map: for a mapped tool, that closes the gap the hook can't see. A call its map says doesn't name where
it acts (a method that acts on an ID or a node, or ignores owner/repo) is sent naming the daemon's own "couldn't judge"
mark (`hook:...`) instead of the fields its server ignores: no list can hold it, so the call is refused (a read marked
`any` still reads), never proposed, and the line says where it acts can't be told from the call. The answer is the
hook's (ran, ask, refused or paused, and the line), MACed with `broker.token` and signed with the answer key under its
own label (`broker-answer`), so it is never taken for an answer to the hook. It looks after an ask with
`POST /api/broker/ask`. A call that runs is given an id with its `ran` verdict (and on its row). If the broker then
stops it before it is sent (its server restarted or can't be written to, or its pin stopped matching), it says so with
`POST /api/broker/stopped` and that id, or the id of an ask the owner allowed and the broker took, and `pin` or
`down`: that one call is marked stopped, one row naming it (verdict `stopped`, `call` or `ask`, `broker` the
reason), the run counts it refused, and what it counted as run is taken back (its sends, the outside content it would
have brought in, the new places it would have reached, an allowed ask's new places counted when it asked included),
unless another call counted them too; it is never judged as a second call. An id is taken once, and only within
fifteen minutes of the verdict that gave it (or of the owner's allow, for an ask); past that it is no such call, and
what it counted counts for good. An ask's new places are held for it until it is answered, fifteen minutes at
most. An ask whose server moved while it waited is closed by the
broker (`gone`, with `refuse`: its `ask-answered` row says the broker closed it and why), before an allow is taken.
An ask is its caller's: one the broker made is never shared with a call the hook asks about, and a holder of
`tools.token` can't look at it, use it up or close it (it is no such ask to them), nor the broker the hook's. The
broker sends `who` with each call it asks about, a digest of the agent's pass and session at the broker (hex, 64 at
most; anything else is none): its ask is shared only by calls with the same `who`, so one agent's identical call can't
use up another's allow. A call the broker held after its `ran` verdict, or after the owner's allow, for longer than
the ran path's five seconds (an allowed ask waiting for a slow re-check of its server's list, a write waiting behind
another) is asked about again right before it is written: `POST /api/broker/confirm` with its id (`call`, or `ask`),
the broker's route only. The daemon answers `ok` if the agent isn't paused and the signed list still lets it run (a
`ran` call still runs; an allowed ask still asks or runs); else it marks that call stopped as `broker/stopped` does,
with `paused` or `list`, and answers no with its line, and the broker doesn't send it. An id it doesn't hold (stopped,
unknown, or past its fifteen minutes) is 404, and the broker doesn't send that call either (joint review J4 item 2).
A no carries `stopped`: true once the daemon marked it; false when its place wasn't sound then and nothing could be
written. The broker sends a call it held and didn't send, that the daemon couldn't answer about or didn't mark
(and a stop the daemon couldn't take), to `broker/stopped` once the daemon answers again (tried for fifteen minutes,
with `unconfirmed` for the first two: the daemon couldn't confirm it still may run), as an ask given up on is closed
(J5 item 9). The broker asks `broker/confirm` outside its server's write lock (J6 item 15). It marks a held call
stopped, and doesn't send it, with `pass` when the agent's pass to it was revoked or ran out while the call waited
(and closes a waiting ask as gone with `refuse` `pass`, which its `ask-answered` row names), and with `gone` when the
agent hung up or cancelled after the call was let run (J6 items 10, 16). Each `broker/check` the broker sends to be
judged carries `rid`, its request id (16 to 32 hex digits, all of which a call's id keeps, so every id taken can be
stopped and confirmed: J7 item 6; the hook's route never takes one): the daemon keeps its
answer under that id for thirty minutes (in memory, 20,000 at most) and answers the same `rid` again with it, never
judging the call twice, and a call it lets run carries `rid` as its id (`call`), so the broker, whose answer was lost
on the way back, can mark it stopped by it; after a restart a `rid` whose call is still kept is answered `ran` with
that id (J6 item 17). A `ran` answered again, or the poll that took an ask's allow answered `approved` again (its
`rid` the one that took it), is first confirmed as `broker/confirm` confirms a held call: the agent not paused, the
signed list still letting it run, and within the fifteen minutes its id is kept; else that call is marked stopped
(`paused` or `list`, one row naming it) and the answer is `stopped` (`verdict` on the check, with `marked` false when
the place wasn't sound and nothing could be written; `status` on the ask, `unconfirmed` for the same), and the
broker doesn't send it (J7 item 2). The broker holds a call from when its check was first sent, not from when an
answer came back, and confirms it before it is written after any lost answer. A broker that stops or crashes after a
call was let run and before it was written to its server (or while it still had a stop or a close to tell) tells the
daemon once it starts again, within the fifteen minutes: such a call is marked stopped with `restart` (J7 item 9).
An ask the broker closes as gone carries the call's `rid`: if that call's poll took the owner's allow (its answer
lost), the allow is marked stopped (one row naming the ask, `unconfirmed` or the broker's stop-only reason), never
left counted as run (J8 low GEN-L2). One judgement per call (J22 L4, L5; this replaces J8 GEN-L6 and J17 generalist
L2): a check judged `refused`, `paused` or `ask` is kept by its `rid` with the gate's own state on disk as well as in
memory (half an hour, 1,000 at most), as a `ran` is kept (above), so the same `rid` asked again after a daemon
restart gets the same verdict (without its line: "judged before the daemon restarted") and writes no row.
`broker/stopped` with `call` naming a `rid` that was judged and didn't run answers `{"ok": true, "judged": "refused"
or "paused", "line"}` (its row is written already; nothing more is), or `{"ok": true, "ask": id}` for an ask, and
writes nothing; 404 only for a `rid` never judged, which alone gets the broker's `busy` row. What happens to rids
across a restart, in one place: kept, for half an hour from the judgement; past it, or if the gate's state was lost,
or if the daemon crashed between a check's row and the save that keeps its `rid` (the save comes right after), the
`rid` is unknown and the check is judged as new: a second row for one call, which the record shows as two rows of the
same tool and destinations' digests, and counted twice in the limits (one call more, never one less). The broker's
ask: each broker call told to wait on it (the verdict handed out, new or shared) is a holder, by its `rid`; a close as
gone (`broker/ask` with `gone`, with or without `mine`) takes that `rid` off, and the ask is closed only when no
holder is left (answered `{"status", "others"}` while some are); each holder is saved as it joins, so a restart never
forgets one (J23 G-L3); past 64 holders the ask keeps no more by name and no caller's close ends it (J23 F-L3); a
holder that died never says so, and the ask, polled by nobody, closes as gone after 45 seconds (round 9 stranger M1);
an allowed one that no broker call takes within 45 seconds of the allow (or of its last poll) closes as gone the same
way, with an `ask-answered` row saying it was allowed after the caller stopped waiting and didn't run (J24 F-L4). A
close with no `rid` (a note from a broker
before J15) closes it as before. What reaches the agent through the broker is the broker's concern, not the daemon's. No upstream server is given
its service's login (the broker's PREREG Amendment 6): each server gets a stand-in of the login's shape and an API
base on the broker's forwarder, a listener on the loopback (786 GitHub's, 787 Slack's) that adds the real login on
the way out, serves only that server's own user, and reports any other caller to the daemon as a refused row
(`broker: forwarder`, BL12): a caller's first refusal a minute, then one report with a `count` (1 to 1,000,000) for
that minute's repeats, which the daemon records as one refusal and counts the rest (outside review M6); a backstop checks each answer as defence in depth (the broker's README).
A call the broker says pays (its map's class `pay`: GitHub's Copilot tools, which GitHub bills; and since J5 item 3 a
call of another tool that names Copilot as a reviewer or an assignee, or mentions `@copilot` in a body it posts) is
refused on every call in v0 whatever the list says of it, recorded with `why: pay`, and never proposed (J4 item 9).
The hook can't tell such a call through a GitHub server it judges itself (it doesn't know which field names a
reviewer): put GitHub behind the broker. A call the broker
stops itself is sent with `refuse`, naming why: `pin` (its server's program or tool list isn't the one the
owner pinned), `dest` (a destination field its map names is missing, empty or not plain), `args` (an input field the
tool's pinned schema doesn't take, or an input that isn't strict JSON or nests deeper than 64: J5 item 1), `down` (its server wasn't running when the call came; the broker's own line
says why), `login` (no login is held for its server: none added, or the owner removed it; it doesn't pass, and the
agent is told the server is unavailable until the owner adds one: J17), `unknown` (a tool name it doesn't serve: not pinned, or hidden by its map; and `resources/read`, as
`trigpoint/read_resource`, since it serves no resources; a name the list can never hold is recorded by its digest, as
any such name), `busy` (a large call the daemon, reading two at once already, couldn't take within the broker's wait
of 30 seconds: sent again small, naming its places and none of its input but its digest, `same`), `full` (the broker
holds as many unsettled calls as it keeps notes of, 4,096, so it refused this one before it was judged: J25 F-L3) or
`checking` (its
server said its tool list changed and the list was still being read again: the pin may match, so it is never called
`pin`; it can also mark a call stopped); `paused`, `list`, `unconfirmed`, `pass`, `gone` and `restart` only mark a held
call stopped (above), so on `broker/check` each is `other` (J5 item 10, J6 items 10, 16, J7 item 9); any other word is `other`. `busy`, `full` and `checking` pass of themselves: the agent's line says so ("make the call again in a
moment"), never that its line of work ends (past the run's 50 refused rows too: J5 item 8), and a `busy` call is told apart from another by its digest, so a
different call refused as busy isn't "refused again" (J4 item 8). Such a call is refused and recorded like any refusal (a row with `why: broker` and `broker:` its
reason; the same again in a run, and past 50, counted on the run's row), never asked and never proposed, and nothing
of its input is shown or bound; while paused, the answer is paused. Only the broker's route takes `refuse`: on the
hook's route (`tools/check`, whose token the agent's user holds) a body carrying it is a bad call, answered 400 and
recorded as a refused row with `why: bad`, never as the broker's. `trigpoint` is the broker's name in the harness,
so a tool list naming a server `trigpoint` is refused when signed, as `bad` and `hook` are, and a refused call naming
one of them is never gathered for a proposal: its line says it can't be proposed. A call carrying a "couldn't judge"
mark (the broker's for a call that acts where it doesn't say, with or without its other places) is never gathered
either, none of its places, since it stays refused whatever is added. A proposal drops an entry it can't sign on its
own, never the whole batch with it.
`harness-settings --broker PORT [--pass-file FILE]` allows the broker's whole server (`mcp__trigpoint` and
`mcp__trigpoint__*`, the forms Claude Code's permissions take for every tool of one server), so every call to it
reaches the broker and is judged there, a tool off the list included (refused, recorded and proposed), never stopped
unseen by Claude Code's own permission check; it keeps the list's tools of every other server allowed, for the hook
to judge; it adds `--broker-port PORT` to the hook's command, sets
`CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT` (660 seconds) so an asked call can wait its ten minutes, and prints on stderr the
managed MCP file's one entry: the broker as an HTTP server at `http://127.0.0.1:PORT/mcp`, its pass read at connect
time by a header helper from the pass file (`/etc/trigpoint/agent/broker.pass` unless named), never written into the
file; it warns when the managed MCP file doesn't name the broker so, or names other servers too. With
`tool-hook --broker-port PORT`, the hook passes a call to the `trigpoint` server on unasked only while the managed MCP
file (root's alone) names `trigpoint` as an HTTP server at `http://127.0.0.1:PORT/mcp` (or `localhost`): the broker
judges it, so each call is judged once. It reads the call's tool name first, at the top level of what Claude Code
sends (up to 16 MiB), before its own limits on an input's size and depth, so a large or deep call to the broker is the
broker's to judge and record, never refused by the hook unrecorded; Claude Code's own resource tools naming `trigpoint` (ReadMcpResourceTool,
ListMcpResourcesTool) are never passed on so: the hook judges them, and refuses them (no list names `trigpoint`).
Otherwise, and in a hook without the flag, a call to `trigpoint` is judged like any other and refused (no list names
it): still judged once, and it doesn't run. Every other server's calls the hook judges as before.

**D18. One push a day.** Proposals, learned limits and tool proposals gather under Needs you, with a badge, and one
push a day at the owner's hour, or within three hours of it if the computer was asleep then (default 9:00 in
their time zone once they set it, `--tz`; until then the daemon machine's zone; `trigpoint-daemon digest`, or Your phone on the
page). A pause pushes at once, because the agent has stopped; so does a call marked ask every time, because the agent
is waiting. A push for a pause already lifted is never sent, even when the one-a-minute gap held it back; events
inside one minute wait together and make one push. Pushes are counted once a phone's push service takes them,
and what a digest showed stays on Today, the phone and `status` until the next digest is sent, so the owner who taps
it sees it; only what is new since the last digest (proposals made or accepted since, the standby's acts, skipped runs) decides whether the next one goes. The digest
has a slot for logins about to expire, empty until the broker exists. One daemon serves one agent, so an owner with
several agents gets one push a day from each (one digest across agents needs a server that sees them all: not built).

**D19. Counting the asks.** `status`, Today and the phone show what was asked of the owner this week (proposals,
pauses the limits made, asked calls) and how many were pauses, and the pushes sent. More than 3 pauses a week on
average over the last four weeks (or the weeks since the record began, counted as at least one) says the limits are wrong for this agent, with what its runs suggest (the learning
rule, max(floor, 3 × p95)) and no proposal written.

**D20. A run due while paused** is refused, noted as a `skipped` row, shown in the digest, and never stacked to run
after the lift: the runner's next scheduled run is the next run.

**D21. One line first.** A proposal may carry a one-line summary in plain English (`propose --summary`, or `summary`
in the agent's request). The phone and the page show it first, marked as the agent's own words, with the exact change
under it; what is signed is the change, never the summary. The daemon's own proposals carry the daemon's summary.

**D22. The standby approver.** A standby is an approver like a phone: its key is in the roles, with a scope the owner
set (the disc's ROLE-9), `lift_once` and `keep_paused`. It may lift a pause once, or keep it; a paper change, a raised
limit, a new tool, an approver change or an asked call it signs is refused and recorded (pass line 22). When it steps
in is the owner's, in a `standby` cap beside the tool list (`trigpoint_daemon/standby.py`): quiet hours in the owner's
time zone (the block's `tz`, required with quiet hours and signed with them, so nothing unsigned moves them;
`quiet_from` and `quiet_to` are minutes after midnight, 0 to 1439, and `quiet_to`'s own minute isn't quiet, so 0 to
1439 leaves out 23:59: v0.1 has no "all day" setting), an ask left unanswered for a set time (default 60 minutes), a
job marked urgent (default 10 minutes). With
no standby cap, nothing approves itself, however long it waits (pass line 24). The keeper judges the rules again when
the standby's approval comes in, and the standby's own program judges them before it signs. It lifts only a pause the
limits made, for a limit the owner had signed when it paused (a default the daemon holds is not one, and signing the
limit after the pause doesn't make it one), once for that limit in its period;
a pause by hand waits for a person, and so does a limits' pause the owner paused by hand on top of (`pause` while
paused writes a `held` row, and the command says so). It lifts only a minute's burst of tool calls
(`calls_per_min`), and its lift waives that limit for the rest of its period, the run (or the UTC day, with no run
open), as an owner's lift does: the agent carries on to the end of its run, and the next run's burst pauses again
(Amendment 11, 3 Dec 2026; before it, a standby's lift waived nothing). Every other pause (spend, calls, time, sends)
the standby keeps for a person. The standby is told which limits are signed, never the limits themselves (the tool list names people's addresses).
An asked call allowed and then overtaken by a pause doesn't run. The standby program reads the pause row whose digest
it signs and judges the rules on it itself; the rules and the limits come from the daemon's view, and the daemon
checks them all again. It keeps looking after a refusal or a daemon restart. A standby's lift of a burst waives it
for its period (above); a limits change the owner signs after the lift ends that, as it ends an owner's lift. The owner can sign "keep it paused" (page and
phone); the standby then leaves that pause alone. Its route takes only a scoped approver's key: a full approver's key given to the standby program is refused, so
nothing lifts as a person through it, and its refusals are rows up to 20 an hour, like a phone's. The lift row carries
the standby's reason (`check-lifts` fails a scoped lift with none, or of a pause it may not lift: not a burst, held by
hand, or a second lift of that limit in its period), and the digest
shows it first (newest first, with Pause again while nothing has paused or lifted since) (pass line 23). It keeps a
given pause once. `trigpoint-daemon add-standby KEY.pub` makes the roles decision adding it with that scope, for
the owner key to approve like any approver change; `check-decision` shows each approver's scope, and fails a
statement that changes the scope of an approver it keeps. `trigpoint-standby --key FILE --token COPY` runs one, as its own user, never a daemon command: it reads the pause
and the rules with `standby.token`, signs what the daemon built, and nothing else. The standby is not the daemon: it
holds its own approver key, on the daemon's machine under its own user (the daemon listens on 127.0.0.1 only); the daemon still holds none (D13).
Not built: a standby hosted by Trigpoint, its "approver hosted by Trigpoint" countersignature, and the terms that go
with it; the customer runs their own.

**D23. Recovery.** Losing a phone or a passkey never locks the owner out while there is a second approver, or the
owner key on another machine (which registers a new approver, D6). The page and `status` ask for a second approver
while there is one only that can approve a change; a standby doesn't count.

**D24. The signed allowlist** (decided 19 Dec 2026; ALLOWLIST_DESIGN.md has the design, PREREG_ALLOWLIST_V1.md
the pass lines). The outside hosts the agent may reach are a `net` cap in the owner-signed limits, beside `tools`,
changed only by a signed caps change like any limit (the disc's LOCK-1 leaves a cap's meaning to the daemon, so the
disc's format is unchanged): `net.hosts`, one entry for each host and port (`HOST`, port 443, or `HOST:PORT`; a name in
its one form or a public address; no wildcards), each with optional `up_bytes_day`, `down_bytes_day`, `conns_day` and `ask`
(the owner allows each new connection once); every entry is reached over TLS through CONNECT (plain HTTP isn't
carried in v1, and an entry with `http` is refused at signing); and
`net.limits` for all hosts together (`up_bytes_day`, `down_bytes_day`, `conns_per_min`, `open_max`, `rows_per_min`),
held at their defaults, marked not signed yet, until the owner signs them. No `net` cap means no host. A cap the daemon
can't read refuses every connection. There is no learn mode in v1: a mode that let connections to unsigned hosts
through would let data out to hosts the agent picks.

The agent's user reaches outside hosts only through the egress proxy, `trigpoint-egress`, its own OS user, on 788,
which the wall lets the agent's user reach (and nothing else new). The proxy asks the daemon on the agent's port, on
its own route with its own token (`egress/open`, `more`, `ip`, `close`, `refused`, `hello`, `ask`; `egress.token`,
read by the proxy's user only; the answer MACed with it), before a byte goes out or a name is looked up, so a name not
on the list is never resolved. The daemon judges: the place sound, the list readable, not paused, the host and port
listed (and its kind: TLS through CONNECT, the only one), the day's and the minute's limits, and
"ask every time". It answers with a lease, bytes each way and 30 seconds, that the proxy renews; a pause, a reached
limit or a list that no longer names the host refuses the renewal, so an open connection is cut within the lease. If
the daemon can't be asked, nothing goes out. The proxy checks the rest itself: the caller is the agent's user, the TLS
SNI is the requested host, the ClientHello doesn't hide the name it asks for (Encrypted Client Hello and ESNI are
refused, `ech`), every address the name resolves to is public and not the box's own (a name with any private,
loopback, link-local, shared or metadata address is refused), and it connects to the address it checked, asking the
daemon again right before it connects and before the first bytes go up.

The rows, all in the `calls` log: `net`, one connection when it ends (host, port, address, start, end, bytes up and
down, why it ended), and once an hour while it stays open; `net-refused`, a refusal (host, port, why), the first time
for each host, port and reason in a run (or a day with no run), up to 50; the rest counted, and written as one
`refused-count` row (`why: net`, with each unlisted host's count) when the run or day ends; `net-count`, connections
past `rows_per_min` in a minute, by host, with their bytes; `net-late-close`, a close that came after the daemon had
closed the connection itself (below). So every connection is on the record, alone or in a count. The proxy keeps a
close the daemon can't take and sends it, after a fresh hello, when the daemon answers again; as a backstop the daemon
closes a connection whose lease ran out 150 s before with no word from the proxy (its whole lease counted, its `net`
row ending `cut: lease ran out with no word from the proxy`), counting that time only while it runs (when it starts,
every connection open on its record gets the 150 s once, the first time it starts after the lease ended); a later
close is the one `net-late-close` row, its figures refunding today's counts down to what the proxy measured moving,
never raising them (a refusal closed late is a `net-refused` row, its lease refunded to nothing). An allowlist state
the daemon can't read refuses every connection (`state-unreadable`) until the owner mends it, moves it aside or
resets it (`allowlist reset-state`, which keeps the file beside, renamed); the daemon looks at the file again each
tick. Its refusals meanwhile are counted in memory, bounded (by reason, the first 50 hosts, the hosts past them, the
repeats), shown on the page and in `status`, and written as one `net-unreadable` row when the state is back or the
daemon stops, the proxy's own refusals told meanwhile among them; a close or the proxy's hello meanwhile is answered
"retry later", so the proxy keeps the close. When the day's counts start again from nothing (a start with no `net.json`
that isn't the first, a state moved aside or reset), a `net-counts-restarted` row says so and why, with how many
connections the proxy still had; the close of a connection the state never knew is a `net-orphan-close` row with
what the proxy measured, counted into today.
The proxy doesn't decrypt TLS: the record shows where, when and how much, never what.

Hosts refused as unlisted (or on another port) are listed on the Limits page (the owner's decision of 20 Dec), each
host once with its count and when last, the most recent first, 200 kept and never a ticked one dropped; at most 10
new hosts a minute enter (past that, counted only), and once full a new host takes the place of the unticked line
refused least lately (a count halving every half hour). An agent can keep a host off this list, or push one off it,
by naming its own hosts. Any host can always be typed, and ticked lines are never pushed out. A tick on a host not
listed says it was not on the list since a time (the list's start, a reset, or the first start with this answer;
never said of a host listed then), turning into "if it was, it has gone" once many hosts have been listed; every line
starts unticked, one that can't be signed says why and has no tick, a model's API has its warning and no tick. The
daemon keeps the owner's ticks; one button makes the caps decision that adds every ticked line (and those of a change
proposed from the command line): one signature, and no growth proposal (unlike D17's refused tool calls). A
tick goes when a caps change adding or removing its host is recorded, by any route; a signature leaves any proposed
line it didn't sign waiting. Signed, a
host leaves the list; refused again after its removal, it comes back. Today has a plain line with the count; never a
push, never sent to a phone; the day's digest counts them.
`trigpoint-daemon allowlist import` reads an agent's existing setup (Hermes, Claude Code, MCP files, code, a plain list,
and with `--from-record` the hosts refused on the record) and proposes lines with where each came from; it never
proposes this machine, a private address or a model's API (the model goes through the door). `allowlist add`,
`remove`, `propose`, `show` and `check` do the rest; a change they propose waits on the local page under Needs you
until the owner signs it (the page opens a fresh decision when the owner looks) or drops it. `harness-settings` allows WebFetch for each signed host on 443 and
sets `skipWebFetchPreflight`, so Claude Code needn't reach a model API for its domain check.

**Where this differs from the owner's decision**, until the owner says otherwise:
- point 8, "starting is one signature": it is one proposal, accepted and then put in, as every limits change is
  (the disc's GROW-5);
- "suggests ask every time only for paying, posting publicly, emailing outside the owner's domain and deleting":
  the page can't tell a public post or an outside email from other sends, so it suggests it for every send and every
  delete (a pay tool is refused on every call in v0, so it never asks and isn't offered the mark);
- "paying is never proposed": a tool known to pay (class pay) never is; a tool the hook gathers has no class, so it is
  proposed as a send, and the owner says what it is before putting it in;
- the standby's "lift once": it lifts only a burst (above), and, since Amendment 11 (3 Dec 2026), its lift waives
  the burst for the rest of the run (or the UTC day), as the owner's own lift does, so the agent carries on to the
  end of its run; it never lifts a limit that adds up;
- point 2, a pause's three answers "Lift once / Raise for this job / Keep paused": Raise for this job isn't a button.
  Lift lets the limit go for the rest of its period (the page says so), and raising a limit for a job is a limits
  proposal, accepted and put in, made on Limits;
- the standby is an approver on the agent's disc, never an agent with a disc of its own: its program holds a key and
  signs what the daemon built, and nothing else;
- point 2, "reserve a per-call approval kind; don't build it": it is built (the `call:` item, binding the call's
  input), because "ask every time" needs a signature that names the one call it allows;
- point 4, "approvals asked this week": counted are proposals, the limits' pauses and asked calls; a put-in
  signature after an accept, an approver change and the lift of a pause by hand aren't counted;
- point 7 and the first run: one proposal of refused calls holds at most 50 calls (and a run writes at most 50
  refusal rows): an agent reaching for more in its first run gets the rest proposed in later runs;
- "ask every time... asks on each call": past `asks_per_run` different asks in a run (default 5) each further
  asked call pauses instead, and a lift doesn't help for the rest of that run: the cap is the only bound on the
  phone buzzing in a loop;
- point 14, one line first: a proposal shows a summary only when the agent writes one (or the daemon, for its own);
  without one the surfaces show the change's target;
- point 9, "any channel in my workspace": a pattern covers what the hook names inside one path, and the hook joins
  GitHub's owner and repo into one (`github:acme/site`); other services' fields (a Slack workspace and channel) are
  separate destinations, so "any channel in my workspace" can't be written as a pattern yet: name the channels, until
  the broker, which knows each service's own fields;
- the standby: it runs on the daemon's machine (the daemon listens on 127.0.0.1 only) with its own token route,
  `standby/view` and `standby/approve`, not a phone's sealed path through the relay; a standby elsewhere needs the
  broker or a phone-like pairing, not built;
- point 10, one push a day: it is one a day from each agent (D18); one digest across agents needs a server that sees
  them all;
- the tool list governs MCP tools only: the harness's built-in tools (files, shell, web fetch) stay under the
  harness's own permissions (D17).

## 3. Out of v0.1

The Mac signing box (Secure Enclave), deploying the relay and the phone page, and the proper notarised Mac helper.
Each is a later step of the build map; deploying is the owner's yes.

### Next

- The standby's quiet hours all day (D22): allow `quiet_to: 1440`, to midnight, so 0 to 1440 is the whole day. In
  v0.1 `quiet_to` is at most 1439 and its own minute isn't quiet, so 0 to 1439 leaves out 23:59.
