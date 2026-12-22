# Trigpoint broker (the tool line)

**PREVIEW.** The broker is a preview in this release: run it on a test box first.

The broker stands between an agent and the services it uses. It holds the services' logins, runs their MCP servers
itself, and asks the Trigpoint daemon about every tool call before it runs. The agent gets one MCP server on this
machine's loopback and a pass for it; it never holds a service's login.

Read `BROKER_V0_PLAN.md` for why, `PREREG_BROKER_V0.md` for the pass lines, and the daemon's `DAEMON_SPEC_V01.md`
(D17) for the tool list. Where they differ from this code, the daemon's spec wins; this README says where the code
differs from the plan. `KNOWN_LIMITS.md` gathers what the broker doesn't do, or does only within limits.

## What it does

- **One MCP server for the agent**: streamable HTTP at `http://127.0.0.1:PORT/mcp` (783 on a box: a port under 1024,
  so the agent's user can't hold it while the broker restarts. 783 is IANA's port for SpamAssassin's
  `spamd`: DEPLOY.md says how to use another) (JSON-RPC: `initialize`, `ping`,
  `tools/list`, `tools/call`, notifications). It answers JSON. `initialize` answers with an `Mcp-Session-Id`, which the
  client sends back; the broker keeps no state for it, and uses it only to keep one client's calls apart from
  another's with the same pass. `resources/list` and `prompts/list` answer empty lists; `resources/read` (Claude
  Code's ReadMcpResourceTool) is "Method not found" and a refused row on the daemon's record (`trigpoint/read_resource`,
  `unknown`). A `tools/call` not answered within a second (an ask waits up to ten minutes for the
  owner) is answered as a stream instead, where the client takes one, with a keep-alive every 15 seconds
  (`keepalive_s`): a progress notification where the call carried a progress token, an SSE comment where it didn't, so
  a harness's idle limit doesn't drop it. A client that hangs up (seen within half a second, on the stream or the plain
  JSON path), or sends `notifications/cancelled` for its own call (same pass, same session), stops the wait: the ask
  closes as gone and never runs after. A client that sends two calls at once under one request id has both stopped
  by one cancel naming it. It refuses a request whose Host isn't its own address or whose Origin is a
  web page's. A request's headers must all arrive within 10 seconds (`header_timeout_s`) of the wait for them, however
  slowly they come (a deadline, not a limit on each read), and its body within that and a second for each
  64 KB (one cut short is recorded as unreadable); `Connection: close` is honoured; a connection that hasn't shown a pass holds one of 16 places, the oldest closed to make room for a new
  one, and one that has holds one of 32 slots, 16 at most for one pass, so one agent's waiting asks and streams can't
  lock the others out. A connection's slot is the first pass it showed: one that shows another pass later
  (a client that changed its pass on a kept connection) is answered 503 once, as busy, and its client connects anew.
- **Passes**: an opaque 256-bit bearer (`tpp_...`), one per agent and harness, for this broker's address only, 30 days
  by default, revocable (`pass revoke ID`, or `--all`, the step after restoring the state from a backup).
  Only its SHA-256 is kept. A revoked or expired pass is refused on its next call. One agent to a box (v0): a pass
  for another agent is refused while one holds a live pass. A pass's expiry is said in `status` and in
  the broker's journal seven days ahead.
- **The tools**: each upstream server's pinned tools that its map doesn't hide, named `<server>__<tool>`
  (`github__issue_read`). Claude Code shows them as `mcp__trigpoint__github__issue_read`. For GitHub that is the 46
  tools its server serves by default, run as DEPLOY.md runs it (its default toolsets, as the pinned build's `--help` lists
  them: context, copilot, issues, pull_requests, repos, users), but the two whose every call pays (`assign_copilot_to_issue`, `request_copilot_review`), which
  aren't listed since every call to them is refused (a call to one is still judged, as pay, and refused),
  and no others: each review round found a new kind of map error somewhere in its 151 tools,
  so v0 serves only the ones it must get right. Every other GitHub tool keeps its audited entry in the map, hidden: it
  is never listed, and a call to it is refused as unknown (a refused row). An owner who adds a toolset audits its
  tools against the server's code at the pinned commit, takes `hide` out of their entries, and pins again.
- **Every call is the daemon's to judge**: `POST /api/broker/check` with the broker's own token (`broker.token`, which
  only the broker's user reads; never the hook's `tools.token`, a copy of which the agent's user holds), the call's
  exact input, and the destinations its tool map names. The daemon's answer must carry its MAC and its signature
  (checked with `answer.pub`, under the label `broker-answer`). The broker's asks are its own: a holder of
  `tools.token` can't share, use up or close one, and an ask is shared only by one agent's identical calls (the broker
  sends `who`, a digest of the pass and session): another agent's same call is an ask of its own. Then:
  - `ran`: the call goes to the server, and its answer comes back; the daemon gives the call an id with its verdict
    (and on its row);
  - `ask` (a tool the owner marked "ask every time"): the broker waits up to ten minutes for the owner's answer, and
    runs the call once, with the input the owner was shown, if they allow it; an agent whose call shared an ask that
    its own earlier identical call used is told so, not that the owner said no. The agent's pass is looked at again
    each time the ask is: a pass revoked (or run out) while the call waits closes the ask as gone (`pass` on its row),
    so an allow after never runs it;
  - a call let run (`ran`, or an ask allowed) and not yet sent is stopped, and marked stopped (`pass` or `gone`, one
    row naming it), if the agent's pass is revoked or runs out, or the agent hangs up or cancels it, before it is
    written to the server: looked for while it is held and right before it is written;
  - before a `ran` or allowed call is sent, it is checked again: if the server's pin stopped matching meanwhile (it said
    its tool list changed and the new list isn't the pinned one), or the server was restarted (a re-pin, a changed
    login, a crash) or can't be written to, the call isn't sent, and the daemon marks that one call stopped
    (`POST /api/broker/stopped` with the id it gave, or the ask's id, and `pin`, `down` or `checking`, or `pass`,
    `gone`, `unconfirmed` or `restart` as said below, taken only
    within fifteen minutes of the verdict or the allow): one more row naming it,
    verdict `stopped`, and the run counts it refused, taking back what it had counted as run (its sends, the outside
    content it would have brought in, the new places it would have reached, an allowed ask's counted when it asked
    included, where no other call counted them too). It
    is never judged a second time. An ask whose server moved while it waited is closed before the owner's allow is
    taken (gone, with the reason on its row), so the agent is told why and the owner's allow never meets a call that
    can't run. A call written to the server that got no answer may have run, and is never said not to have. A server
    that says its list changed is listed again at once, one re-check at a time (one said during its first listing
    too); a call waits up to 5 seconds for it, and runs if the pin matches; one still waiting then is refused (or, after
    a `ran` verdict, stopped) as `checking`, never as a pin that doesn't match. An ask goes on waiting through a re-check
    however long it takes, and an allowed ask waits for it up to the ask's own ten minutes; only a list found changed
    closes it as `pin`. `status` says `checking`, never `ok`, from the moment a re-check starts until it ends;
  - a `ran` or allowed call held for longer than the ran path's 5 seconds after its verdict or its allow (an allowed
    ask waiting for a slow re-check, a write waiting behind another to the same server) is asked about again by its
    id before it is written (`POST /api/broker/confirm`, the broker's route only), outside the server's write lock, so
    a slow daemon never holds up another call's write; one that then waits past the window again behind another write
    is asked again (five tries at most, then stopped as `unconfirmed`): if the agent was paused
    meanwhile, or the signed list no longer lets it run, the daemon marks it stopped (`paused` or `list`, one row
    naming it, what it counted taken back) and it isn't sent; a daemon that can't say (no answer, or past the
    fifteen minutes it keeps the id) means it isn't sent either. One the daemon couldn't answer about, or said no to
    without marking it stopped (its place wasn't sound then), is reported stopped (`unconfirmed`) once the daemon
    answers again, tried for fifteen minutes, as an ask given up on is closed; so is a stop the daemon couldn't take.
    The 5 seconds are timed with a monotonic clock, so the wall clock set back doesn't make a held call look fresh;
  - `refused` or `paused`: an error result with the daemon's line;
  - the daemon unreachable, or an answer that isn't its own: the call doesn't go out. Each check carries the broker's
    request id: one whose answer is lost on the way back (the connection broke or timed out) is asked again with the
    same id, twice, and the daemon answers it as it did, never judging it twice; a call it let run carries that id as
    its own, so if no answer comes back (or the daemon is then unreachable, or busy) the call isn't sent and the
    daemon is told it was stopped (`unconfirmed`) by that id once it answers again, tried for fifteen minutes. A `ran`
    (or an allow) answered again is confirmed by the daemon first, as a held call is: paused, off the list or past its
    fifteen minutes since, it is marked stopped and answered `stopped`, and isn't sent. A call is held from when its
    check (or the poll that took the allow) was first sent, not from when an answer came back, and after any lost answer
    it is confirmed before it is written, however soon. What the broker must still tell the daemon (a call let run and
    not yet written, an ask it waits on, a stop or a close it is still trying) is kept in `held.json` in its state
    (0600) as well as in memory: a broker that stops or crashes tells it once it starts again, within the fifteen
    minutes, a call let run and never written marked stopped as `restart`. A call's note is taken off right before it is
    written to its server (and if `held.json` can't be written then, the call isn't written), so a call that may have
    run is never said not to have. With 4,096 notes kept already (32 calls run at once, so not reached in use) a call is
    refused before it is judged, with its own reason `full` (it passes: make the call again in a moment), never sent
    with no note. Identical calls that share one ask: when one takes the owner's allow, the others' notes are taken off
    before it is written, and the daemon marks an ask stopped only for the request id of the call that took it, so a
    restart never says the call that ran was stopped. One judgement per call when an answer is lost: the daemon keeps
    each check's verdict under its request id (allowed, refused, paused, or the ask it waits on) in memory and with
    its gate's state on disk, for half an hour (1,000 at most), so a daemon restart in between changes nothing; a
    check asked again, or a stop by that id, gets the same verdict back and writes no new row. When the daemon is busy
    after a lost answer, the broker asks by the id: a call it let run is marked stopped; one it refused or paused is
    told the daemon's own line (never "busy"), with no second row; one that waits on an ask lets go of it; only a
    check the daemon says it never judged gets the busy refusal's row. Past the half hour, or if the daemon's state
    was lost or a crash came between its row and its save, the id is unknown: that check is judged as new (a second
    row, which the record shows beside the first, the same call by its digests). Identical calls that share one ask:
    the daemon counts each call it tells to wait on it, by its request id, as it hands out the verdict; a call that
    lets go is taken off, and the ask closes only when none is left (one that died is never heard from again, and the
    ask, polled by nobody, closes as gone after 45 seconds). While an ask waits, a poll the
    daemon doesn't answer doesn't end the wait: the broker polls again less and less often (up to every 30 seconds)
    within the ask's ten minutes, and an ask it gives up on while the daemon is away is closed as gone once the daemon
    answers again (tried for fifteen minutes; not while an identical call made again waits on it),
    so an allow given meanwhile never runs it;
  - the daemon busy (it reads two large calls, over 300 KB, at once): the broker waits for a place, up to 30 seconds
    (`busy_wait`), and if it gets none, the call is refused with `busy` (below), in a small body naming its places and
    carrying none of its input but its digest (so another call refused for busy isn't taken for this one again), and
    the agent is told it passes: make the call again in a moment.
  - A call the broker stops itself before asking (a pin that doesn't match, a mapped destination missing or not plain,
    an input field the pinned schema doesn't have, an input that isn't strict JSON or nests deeper than 64 (NaN,
    Infinity, a number too large for a double, text holding a lone surrogate, which would reach the server as other
    bytes than the daemon bound; Python reads them, and GitHub's server ends its session for every
    agent on a line it can't read, so no line that isn't strict JSON is ever written to a server), a server not running, a tool name it doesn't serve, a daemon too
    busy to take a large call, a re-check of its server's list still running) is told to the daemon with a reason
    (`refuse`: pin, dest, args, down, login, unknown, busy, checking, full; `login`: a server with no login held is
    unavailable until the owner adds one, never "make the call again") and recorded as a refused row, `why: broker`; the
    agent's line ends with the broker's own why. A request with a good pass that the broker can't read (over 4 MB,
    no length, not JSON, nested too deep, holding more than 65,536 values, or sent while every slot for a connection
    with a pass is taken) may be a tool call: it is recorded as `trigpoint/unreadable_request`, `args`. Its values (each
    string, key, number and container) are counted from its punctuation before it is read, so one past
    the bound is refused on the record without being read; one under it waits for room in a 256 MB budget by its
    weight (8 bytes a byte of it, 1,000 a value), as answers wait to be scrubbed. One it reads that carries a `tools/call` but
    that it won't take as a call (a batch, no `id`, an `id` that isn't a number or a string of 200 at most, `jsonrpc`
    not "2.0", an `Mcp-Session-Id` that isn't up to 128 visible characters) never runs, and is recorded as
    `trigpoint/malformed_request`, `args`.
- **Tool maps** (`maps/github.json`, `maps/slack.json`): which of a tool's own input fields name its places, from the
  server's own schemas. A mapped field that is missing, empty or not plain refuses the call; an input field the tool's pinned
  schema doesn't have refuses it (whatever the schema's `additionalProperties` says); every other input
  field of a served tool is listed in its entry's `known`, audited as naming no place (for GitHub, from its server's
  code at the pinned commit), and `pin` refuses a server whose served tool has a field that is neither, so a field an
  upgrade adds that names another place, at the top or inside another field, is never served unjudged (a field under a
  place field is judged with it, a place's value being plain text; one under a field the map reads only to choose or to
  check, `dest_if`, `unnamed`, `plain` or `pay_if`, counts as judged only where `known` lists it; and a field whose
  schema is open in a way the broker can't follow, `additionalProperties` below the top, a `$ref`, `items` as a list
  or `prefixItems`, refuses the pin too); `hide` keeps a
  tool from the agent; a tool the map doesn't name is hidden where the
  map says `"unmapped": "hide"` (GitHub's does), else judged as a write that names
  no place. `tools/make_github_map.py`
  builds the GitHub map from GitHub's MCP server's tool snapshots; it maps every one of the server's 151 tools and
  serves 46. Optional fields a call gives only in part (an owner without its repo) are judged where the server acts,
  as the map states it from the server's code, or else as a place that can't be named (below): GitHub's
  `issue_dependency_write` fills `related_owner` and `related_repo` each from `owner` and `repo`
  (`{related_owner|owner}`), so `related_owner: victim` alone is judged `github:victim/REPO`; `list_discussions` and
  `list_discussion_categories` with no repo read the owner's `.github` repo; the notification tools ignore an owner
  without a repo (the login's own notifications: no place); `issue_write`, `create_issue` and `projects_write` take
  their pairs only together (one alone is refused, `dest`); the ruleset and custom-property tools never act on an
  owner or a repo alone; `ui_get` with method `issue_types` reads the owner's organization, whatever `repo` says, and
  is judged at `github:OWNER`. A call is never judged on fields its server ignores: a tool's `unnamed`
  entry names the calls that act on an ID, a node or somewhere else the call doesn't name (by the values of a field,
  `method`, whose place the call does name; any other value, another spelling or none doesn't), and such a call names
  the daemon's own "couldn't judge" mark instead (`hook:the-broker-cant-tell-where-this-call-acts`): it matches no
  place a list can hold, so it is refused (a read the owner marked `any` still reads) and never proposed, and the
  agent is told why. With `keep`, the call's mapped places are judged as well. In GitHub's map, from its server's code
  at the pinned commit: `pull_request_review_write`'s resolve_thread and unresolve_thread, `resolve_review_thread`,
  `unresolve_review_thread`, `discussion_comment_write`'s update, delete, mark_answer and unmark_answer,
  `projects_get`'s get_project_status_update and get_project_view, `projects_write`'s update_project_items (its items
  in `items[]` aren't judged), `sub_issue_write`'s add and `add_sub_issue` (with the parent's repo kept), and
  `issue_read`'s get_sub_issues and get_parent (they return other issues, heading and body, which GitHub lets be in
  another repo; with the repo kept);
  `create_or_update_file` with `allow_symlink_write` given as anything but false (it retargets a symbolic link, so
  what the link then reaches isn't the path the call names; with the path kept), and `update_pull_request_branch`
  (for a pull request from a fork it writes the fork's head branch, in another account; with the base repo kept);
  and any call whose optional fields the map doesn't say the server fills, given only in part. A field written `{organization|@account}` is the login's own account when the call
  leaves it out: `fork_repository` and `create_repository` with no organization act there. A fork is judged at the
  repo it copies and at `github:ACCOUNT/REPO`, the name GitHub gives it; where that account already holds another
  repo of that name GitHub may name the fork `REPO-1`, a place the judged destination doesn't name (the same account,
  a copy of a repo the call names: stated). The upstream's `account` in
  the config names it (the owner's word: the broker doesn't check it against the login; `pin` could ask the server's
  `get_me` on the box, which v0 doesn't do, since the bench sends nothing to GitHub); without it such a call is refused, and the agent is told to name
  the organization. `trigpoint-broker pin` and `status` show each of these, and
  every `note` the map holds, to the owner. A call names 20 places at most, its repo counting as one:
  `push_files`, judged at its paths only, takes 20 files. The ruleset and custom-property tools act at the level their `level` field
  names: every place field a call gives is judged (`github:OWNER/REPO`, `github:ORG`, an enterprise as
  `github:enterprise:SLUG`). A server whose map can't be read lists none of its tools (which of them the map hides
  can't be known), and every call to it is refused.
  A read whose content can come from anywhere in its repo is judged at the repo, never at a path in it:
  `get_file_contents` returns a symbolic link's target's content, and for a path that isn't there lists matching paths
  from the whole tree; `list_commits` returns the repo's commits, the path only filtering them; a review comment's path
  (`add_comment_to_pending_review`) only places it in the pull request. Their `path` must still be a plain path (`plain`
  in the map: no empty, `.` or `..` segment, nothing escaped), so it can't climb out of the repo. The writes that name a
  path (`create_or_update_file`, `delete_file`, `push_files`) act at that path, as the server's own check of it
  (`validateRelativePath`) and the Git data API do, and are judged there and never at the repo: a `to` entry of a folder
  (`github:acme/site/docs/*`, or `github:acme/site/docs`) admits a call whose every path is inside it, and refuses one
  with any path outside (a `push_files` of `docs/a.md` and `.github/workflows/x.yml` is refused whole); the repo's own
  entry admits every path in it; the daemon proposes a refused write at its path's folder, never at the bare repo. A
  write or a delete at a folder's path (`.github`) asks when an `ask` entry names a place under it
  (`github:acme/site/.github/*`): a blob there replaces the folder whole. Each tool's entry says whether its call can
  reach a path it doesn't name (`reaches_paths`, true or false, decided from the pinned server's source and written by
  `tools/make_github_map.py`, whose REACHES_PATHS says why for each): in GitHub's map the reads judged at the repo
  above, `get_commit` (its patch), `pull_request_read` (its diff and files), `merge_pull_request`, `fork_repository`,
  `create_branch`, `update_pull_request_branch`, the file writes and the Copilot tools are true, the other 31 served
  tools false; Slack's six are false. The daemon reads it from the map in `/opt/trigpoint-broker/maps`, believed only at
  the sha256 the broker sends with each check (the pinned map's): a call judged at a repo, or wider, of a tool that
  reaches asks when an `ask` entry names a place inside that repo; a tool the map doesn't mark, or a map that isn't
  the pinned one, counts as reaching. A repo renamed or moved on GitHub answers at its old
  name too (GitHub redirects it): name both in an `ask` list, or use a pattern. A place's owner and
  repo are compared without letter case, as GitHub compares them, and a repo is named as GitHub reads it: a trailing
  `.git` (any case) is dropped and a trailing `/` on the repo field names the repo itself (`repo: "Prod.git/"` is
  `github:acme/prod`), as the daemon's hook names it, and the daemon drops them too, whoever sends the place; an owner or
  repo with a trailing `.` (`prod.`, `prod.git.`), whose reading by GitHub isn't known, is refused; a repo or
  owner with a `/` inside, a `%`, a space or anything but printable ASCII is refused, never judged; so is a path inside
  a repo with a space, a `%`, a `\`, `?`, `#` or `*`, or anything but printable ASCII (`docs/my file.md`,
  `docs/café.md`): such a call is refused, `dest`; the path inside a repo is compared exactly, as git
  does (`github:acme/site/docs/*` doesn't admit `DOCS/x`). `assign_copilot_to_issue` and `request_copilot_review`
  start Copilot work GitHub bills (premium requests, Actions minutes): their class is `pay`, which the daemon refuses
  on every call in v0 and never proposes. So does a call of another tool that names Copilot (the map's
  `pay_if`): a reviewer on `create_pull_request` or `update_pull_request` (the server passes reviewers to the same
  request `request_copilot_review` makes, and `copilot-pull-request-reviewer[bot]` there starts a billed review), an
  assignee on `issue_write` (Copilot's coding agent), any login holding "copilot" in any letter case, with or without
  `@`, `app/` or `[bot]`; and a body any served tool posts that mentions `@copilot`, which asks Copilot's coding agent to
  work on a pull request. The agent and the owner are told why; `pin` and `status` list it.
- **Upstreams** run as stdio children, started by the absolute path of a pinned program: its SHA-256 is taken from the
  open file and the child is started from that same open file. The login is in the child's environment only (and so
  in its `/proc/PID/environ`). On a box each server runs as an OS user of its own (`user` in its config, with `home`,
  that user's own folder): the broker changes to it in the child before the server runs, then enters its home as it, so
  the server can't read the broker's state (the store's key, every login, `broker.token`), another server's environment
  or the broker's, and its environment is readable by that user and root only (DEPLOY.md: the users, the unit's
  capabilities, the wall's rows for each). It takes only a user made for the server: no login shell, its home the
  configured one, a group of its own alone, and none of the users DEPLOY names for other roles. Every child drops every
  capability and sets no_new_privs before its program runs; a child whose broker died while it started never runs.
  Without `user` it runs as the broker's own user and can read all of that; `status` says so, and the broker refuses it
  while it holds any capability as a user that isn't root (under its unit). `serve` and `pin` set a seccomp filter on
  the broker as they start (and refuse to start where a configured server's
user isn't one the broker would run a server as), so
  its unit's CAP_SETUID and CAP_SETGID reach only the configured servers' users, never root or another service's
  user, and no user namespace can be made (`trigpoint_broker/confine.py`; DEPLOY.md, the unit). The backstop holds each
  child's login from before the child starts until it is dead and both its readers have stopped; a child being stopped
  has its answers dropped (the call is told "the server restarted"). Its stderr goes to `upstream-NAME.log`, scrubbed,
  read 64 KB at a time and cut to 4,000 characters a line; past 8 MB it moves to `upstream-NAME.log.1` (one kept). A
  server that takes no more of its input for 30 seconds is restarted, so it never holds up the calls behind it.
- **Pins**: the program's hash (the file the config's `command` names: for Slack's connector `/usr/bin/python3`, the
  interpreter's file only, not Python's standard library or the shared libraries it loads, so a Python update makes
  Slack's pin stop matching until the owner pins again), the hash of each file it runs, the map's hash, the
  hash of its whole entry in the broker's config (`command`, `args`, `env`, `pin_files`, `user`, `home`, `login`,
  `token_env`, `account`, `map`) and the
  `tools/list` answer's hash. `pin` starts the server with a stand-in of its login's shape, never the login: it
  runs outside the broker's unit. A server whose tool list holds the login it was given is refused,
  and `pin` says so (its pin could never match). The forwarder adds a server's login only while its program, the files
  it runs, its map, its whole entry in the broker's config (checked on the open program file it then runs, before it
  starts) and its tool list are the pinned ones; never pinned, or changed since, and its calls are refused. A pin that
  doesn't match, and a login withheld, are said once in the broker's journal, with the command that pins it.
  The owner pins after reading what changed (`trigpoint-broker pin`): every part of a served tool the agent sees that
  changed (its description, its name as shown, annotations, each input field and its description), and a new tool whole.
  A mismatch, at start or when the server says its list changed, refuses every call to that server, says why to the
  agent in the broker's own words (how many tools are new, gone or changed, with the names that look like a tool's;
  never the server's own text: its names, why it didn't start, a failed listing's error; those go to the journal and
  status), and is a row of the daemon's calls log for each call; a server whose pin doesn't match is started again every
  ten minutes, and `pin`, finding the pin matches while the running broker is stuck on it, says so and has it started
  again; the agent is shown the pinned list, never the changed one. What a server says of itself (its tool list, its
  name, why it didn't start) is scrubbed of every login before it is shown, written (`pins.json`, `observed.json`,
  `status.json`) or served; the list's hash is of what the server serves.
- **The sealed login store**: one file per login, 0600, sealed with the daemon's envelope code (X25519, HKDF-SHA256,
  XChaCha20-Poly1305) to a store key only the broker's user can read; the login's name is bound into its envelope.
- **Slack** (`trigpoint_broker/connectors/slack_mcp.py`): a small connector of the broker's own, standard library
  only, run as an upstream like GitHub's (its own map and pin), over Slack's Web API with a bot token from the store:
  `list_channels`, `get_user` (read), `read_channel` (read, outside content), `add_reaction` (write), `post_message`
  (send), `delete_message` (delete). A channel is named by its ID, never its name (`slack:C0123ABCD`). It talks only to
  `SLACK_API_BASE`, the broker's forwarder, which adds the bot token, and follows no redirect.
- **Logins out of the servers**: no upstream server is given its service's login. Each gets a
  stand-in of the login's shape (its fixed prefix kept, the rest random) under the name it reads, and an API base on
  the broker's forwarder (`trigpoint_broker/forwarder.py`), a plain-HTTP listener on the loopback, one port a service
  (`forward` in the config): GitHub's server with `GITHUB_HOST=http://127.0.0.1:PORT` (its GitHub Enterprise layout:
  `/api/v3/`, `/api/graphql`, `/api/uploads/`, `/raw/`), Slack's connector with `SLACK_API_BASE`. The forwarder runs in
  the broker, as its user, and:
  - knows the caller's OS user before reading a byte, and serves only that service's server's own user: on a box by
    the mark the wall sets on that user's connections to its port (`forward.mark`, DEPLOY.md), on the bench by the
    caller's uid in `/proc/self/net/tcp`; any other user, the agent's included, gets 403 on the accepting thread
    (no thread of its own), and the first attempt is a row on the daemon's record (`trigpoint/forwarder-SERVICE`,
    `broker: forwarder`); repeats are counted (D5). A caller's refusals are one event in `events.jsonl` and
    one report to the daemon when its minute opens, and when the minute ends its repeats are one more event and one
    more report, with their count, which the daemon adds to the record's refused count: the full count reaches the
    record, as a row plus a count (D5). A report the daemon can't take then is kept, and told when it answers again
    or by the broker started next, within 15 minutes; one the broker stops before making is kept the same way.
    So a flood can't rotate the owner's events away; the server's own connections take at most
    32 threads, one more is answered 503;
  - sends each path to its own fixed host (GitHub: `api.github.com`, `uploads.github.com`,
    `raw.githubusercontent.com`; Slack: `slack.com`), over TLS, through the egress proxy (`egress_proxy`), whatever
    the request names;
  - swaps the server's stand-in for the real login (`Authorization: Bearer ...`) only while that server's pin matches
    (its program, files, config entry, map and tool list); otherwise it answers 401 and sends nothing;
  - passes a redirect to the same host back by its loopback path, and refuses one to another host (502), never
    following it;
  - masks the login's listed forms (below) in what comes back, same length, so a service echoing it never puts it in
    the server's memory;
  - answers its own errors (404, 401, 411, 413, 502, 504) and writes its log lines (`forwarder.jsonl` in the broker's state, apart from `events.jsonl`)
    in fixed words, a status and a path: never a header.
  The login is read fresh for each request, so a login added again takes effect on the next one. GitHub's login may
  be a GitHub App (`trigpoint_broker/ghapp.py`): the broker mints its installation tokens, an hour each, on demand,
  renewed on the first request made within ten minutes of expiry or later, and the forwarder adds the token of the
  moment; the server never holds the App's key or a token.
- **The backstop** (`trigpoint_broker/backstop.py`): defence in depth only. Every answer to the agent, errors and
  keep-alives included, and every line the broker writes, is checked for each held login and the daemon's token,
  exactly: whole and its first 12 characters past any fixed public prefix (with the prefix and without it), each raw,
  URL-encoded (some or every character as %XX, the hex digits in any case, or `+` for a space), and base64 or base64url at each
  of the three byte alignments. A match is replaced with `[a held login was removed here]` and counted in
  `events.jsonl`. Nothing else is looked for: a login split, spaced out or encoded another way isn't. The redactor
  that searched for those (decoding layers, pieces chained across an answer) is gone from the broker (it is in the
  history before this change); the login stays out of the agent's reach because the server never holds it, not by
  searching for it.
  The check is linear in an answer's size; a server's answer is taken up to 32 MB (one line of its output).
  Answers are weighed before they are read (`trigpoint_broker/bounds.py`): a request or a server's line that isn't
  UTF-8 is refused before it is counted, and one past its values or nesting isn't read.

What it doesn't do: the tool list decides what can run, and the broker makes sure each call is judged on the places
its own fields name. Text a service returns (an issue, a message) can still say anything to the agent; what the agent
then asks for is judged like any other call. A read is judged at the repo it names, but GitHub keeps a repo's objects
with its fork network's: a commit sha or a ref that exists only in another repo of the same network (a fork, someone
else's, perhaps since deleted) can be read through `get_commit` or `get_file_contents` naming this repo (unconfirmed on
the bench, which sends nothing to GitHub; the server at the pinned commit passes the sha or ref on as given, so the
broker can't tell). A list that admits a repo admits what GitHub serves under its name. Two reads carry a few words of
another repo's that the broker can't judge apart (the sweep of every served read at the pinned commit):
`issue_read`'s get returns, beside the issue, the heading, state and link of its parent issue and of the pull requests
set to close it, which may be in another repo; and `pull_request_read` of a pull request from a fork returns that
fork's commits, diff and files as the pull request's own. Every other served read returns the repo it names (or, for
the search tools, what GitHub's search returns, judged as such).

A repo whose ruleset (or settings) asks Copilot to review pull requests automatically starts a Copilot review, which
GitHub bills, when the agent opens a pull request (`create_pull_request`) or marks a draft ready (`update_pull_request`
with `draft` false), and on later pushes to its branch where the ruleset says so (`push_files`,
`create_or_update_file`), with no Copilot named in the call: the broker can't see a repo's rulesets, so such a call is
judged as the write it is, never as pay. Turn automatic Copilot review off in the repos the agent may
open pull requests in or push to, or keep those tools off its list there.

GitHub's server is run with a fine-grained token: with a classic one (`ghp_...`) it asks GitHub for the token's scopes
at each start and serves every tool when that ask fails, so its tool list would depend on the network at that start
(DEPLOY.md).

## Each call judged once

The broker is the one MCP server in Claude Code's managed MCP file, named `trigpoint`, and it judges each call to it.
`harness-settings --broker PORT` (the release's daemon, `daemon/`) allows the broker's whole server in Claude Code
(`mcp__trigpoint` and `mcp__trigpoint__*`, the two forms Claude Code's permissions docs give for every tool of one
server), so every call to it reaches the broker, a tool off the list included: that one is a refused row and a
proposal, never stopped unseen by Claude Code's own permission check. The other servers' listed tools stay allowed.
The daemon's hook still runs before every MCP call: it passes a call to the `trigpoint` server on without asking the daemon, but only while the managed MCP file,
which root owns, names `trigpoint` as an HTTP server at `http://127.0.0.1:PORT/mcp`. Every other MCP server's calls
the hook judges as before. So a call through the broker is judged once by the broker, and a call to any other server
once by the hook. A hook set up without `--broker` judges the broker's calls itself and refuses them (the list never
names `trigpoint`): the call is still judged once, and doesn't run. The daemon refuses a tool list naming a server
`trigpoint`.

The broker, not the hook, judges because only the broker knows each tool's own fields, holds the exact input
that runs, and can stop a call the hook can't see (a pin that doesn't match, a server not running).

## Where the code differs from the plan

- The plan has the broker ask with its own copy of `tools.token`. It asks with a token of its own, `broker.token`, on
  its own route (`/api/broker/check`, `/api/broker/ask`): the agent's user holds a copy of `tools.token` for the hook,
  and with it could have shared, used up or closed an ask the broker was waiting on.
- The plan serves GitHub's MCP server's tools through the broker; v0 maps only the 46 its default toolsets serve
  and lists 44 of them to the agent (the two that pay are refused), and keeps the other 105 hidden:
  see "The tools" above.
- The plan gives a headless pass's notice 3 days before it runs out; the broker gives it seven days ahead, in `status`
  and once in its journal.
- The plan's broker listens at `127.0.0.1:7790`; on a box it is 783, a port under 1024 the agent's user can't take
  while the broker restarts.
- The plan calls Slack "five tools"; the connector has six (`list_channels`, `get_user`, `read_channel`,
  `add_reaction`, `post_message`, `delete_message`), classed as the broker spec's 5.2 table classes them.
- The plan has the login added with `trigpoint-daemon tools login add github`; it is `trigpoint-broker login add
  github`, run as the broker's user (the daemon's command line never touches the broker's store).
- The plan's GitHub server is the release binary; the release downloads weren't reachable from the bench, so the
  bench's real-binary check (`test_github_binary.py`) uses one built from source at a pinned commit
  (`pins/github-mcp-server.json`). Either is fine on a box, checked against its own recorded hash.

- The plan gives each server its login in its environment, and a redactor keeps it out of what the agent gets. The
  broker gives each server a stand-in and adds the login on the way out; GitHub's server runs in
  its GitHub Enterprise layout (`GITHUB_HOST` at the forwarder), in which `search_issues` searches by its syntax (not
  in plain words) and `pull_request_review_write` takes no `resolutionReason`.

## Run it

Python 3.11 or later, standard library only, plus the daemon's library (its `tpcrypto` and `keyfile` modules):
installed, or a checkout named by `TRIGPOINT_DAEMON`.

    export TRIGPOINT_DAEMON=/opt/trigpoint-daemon
    trigpoint-broker serve --config /etc/trigpoint-broker/broker.json

The config's format is in `trigpoint_broker/config.py`. The command-line twins run as the broker's own user and never
take a login or a pass as an argument:

    trigpoint-broker login add github --config C     # from a hidden prompt (or one line on stdin)
    trigpoint-broker login remove github --config C
    trigpoint-broker login list --config C
    trigpoint-broker pin github --config C           # shows the program, the map and every tool that changed; asks
    trigpoint-broker pass grant --agent A --harness claude-code --out FILE --config C
    trigpoint-broker pass revoke ID|--all --config C
    trigpoint-broker pass list --config C
    trigpoint-broker status --config C               # the wall, servers, pins, map notes, logins, passes, expiries

A running broker reads its pins, logins and passes again when they change: a re-pin or a new login restarts the
server it concerns, and only that one (calls to the others go on); a call made meanwhile waits for the restart and
is judged again on the new pin and map: a tool the new map hides or the new pin drops is one the broker doesn't
serve, and a field the new schema drops is refused. A server whose map can't be read isn't started again
every second; a revoked pass is refused on its next call. There is no admin socket.

DEPLOY.md says how to set it up on a box: its user, its unit, its store, the wall and the leak checks. `deploy/` holds
the files it installs: the walled units' AppArmor profile (`trigpoint-walled.apparmor`), the wall's table
(`wall.nft`, which replaces itself whole on each load) and its units
(`trigpoint-wall.service`, and a timer that looks again every minute), the broker's unit, squid's config for the
egress proxy, and an apt hook that says when Python changed under Slack's pin. `bin/trigpoint-wall-check` is what the
units run, as root, to refuse a start without the wall.

## Tests

    cd tests && python3 -W ignore -m unittest discover -p 'test_*.py'

They need the release's daemon (`TRIGPOINT_DAEMON`, default `../daemon`: it has the `forwarder` refusal code) and its
disc (`TRIGPOINT_DISC`, default `../disc`) and Node (the daemon's test kit makes a passkey). They use ports
18800-18899 and folders under `scratch/` only (`TPB_SCRATCH` moves them). Run as root, `test_review_j5.py` and
`test_review_j6.py` make test OS users (`tpbj5*`, `tpbj6*`, with homes under the scratch folder) to run servers as
users of their own and the broker with its unit's capabilities (`setpriv`), and remove them, by name, after.
`test_bench.py` runs the daemon as its own process with a signed tool list, the broker in front of
`tests/fake_github_mcp.py` (a stand-in for GitHub's MCP server serving the real server's own tool list), and the
agent's calls; `TPB_LATENCY_N` sets how many calls the latency check makes (default 200). `test_claude_code.py` has
Claude Code's own MCP client (where it is installed) connect to the broker with the entry `harness-settings --broker`
prints, and runs a session of Claude Code's own loop through the broker on the live bench with a stand-in for the
model's API on the loopback (`tests/fake_model_api.py`; no model is called): a listed read runs, a call off the list
is refused, and an "ask every time" call runs once after the owner allows it. `test_review_j7.py` makes test OS users
(`tpbj7*`) as root, and removes them by name. `test_slack.py` runs the Slack connector against a fake Slack Web API
(`tests/fake_slack_api.py`), through a forwarder. `test_login_out.py` checks the forwarder (its fixed hosts, the
stand-in swapped for the login, redirects, every error path free of the login, another OS user refused and recorded)
and GitHub's own server behind it, with no canary in the server's memory, environment or arguments
(`tests/procscan.py`). `test_bench.py`'s leak test looks into every server's memory after each of its 200 tries; another
connects as another OS user and finds the refused row on the daemon's record. The harnesses, in the order
they were first run: Hermes, Claude Code, LangGraph, the OpenAI Agents SDK and Strands; Claude Code by
`test_claude_code.py` (above), and `test_harnesses.py` runs the other four on the live bench, each from its own Python
environment under `scratch/venvs` (`TPB_HARNESS_VENVS`; a harness whose environment isn't there is skipped); their
cards are in `docs/harnesses/`. `test_github_binary.py` checks GitHub's own server, built from source as
`pins/github-mcp-server.json` records (`CGO_ENABLED=0`, static: the file whose sha256 the pin holds, be33f169...), at
`scratch/go/out/github-mcp-server-static` or where `TPB_GITHUB_BIN` names it. A build with cgo
(`scratch/go/out/github-mcp-server`) is another program with another sha256, and the test fails on it. The suite's
ports are 18800-18899, or the range `TPB_PORTS=LO-HI` gives (any unprivileged ports).

## Licence

The code is under the Apache License 2.0 (`LICENSE`). This README and the other documents are under Creative Commons
Attribution 4.0 International (CC BY 4.0, `LICENSE-docs`). The copyright holder is named in `NOTICE`.
`tests/fixtures/github_tools.json` and `maps/github.json` are built from GitHub's MCP server's tool snapshots (MIT,
`tests/fixtures/github-mcp-server.LICENSE`).
