# The signed allowlist: design (for review before it is built)

**Status: reviewed and approved (19 Dec), with changes, which are made below: no learn mode in v1 (section 3), refused
hosts grouped and never pushed (section 1), the door's pin left to its own fix (section 5), three more pass lines
(section 7). The pass lines are pre-registered in `PREREG_ALLOWLIST_V1.md`.**

## Where the build departs from this design

Built on branch `allowlist` (19 Dec 2026); the pass lines' results are in the build's report. Where it differs from
what is written below, the build is right and this says why:

- **The daemon's route is on its agent port, 782**, not the page port: as the broker's route is, so the proxy's user's
  wall rows name 782 (section 2 says 781).
- **A lease is a share, not the whole day.** A connection's lease is a quarter of what is left of each limit (all of
  it under 1 KB), at most 1 MB up and 16 MB down, renewed as it is used: with the whole day's room in one lease, a
  second connection to the same host at once was refused.
- **A change proposed from the command line waits on the page.** A caps decision lasts ten minutes, and one opened by
  `allowlist import --propose`, `add` or `remove` isn't one the page lists, so the daemon keeps the lines proposed and
  shows them under Needs you; the page opens a fresh decision when the owner looks.
- **The refusals made after the daemon said yes** (an SNI that isn't the host, a private address, a name that didn't
  resolve) are told with the connection's close, as `refused: WHY`, and are `net-refused` rows, never `net` rows.
- **The box's own addresses** are refused by the proxy (from the kernel's tables) and, for its user, by the wall's
  drop of every loopback address but the resolver's and the daemon's: traffic to an address of the box goes over the
  loopback. The wall has no `fib` row.
- **Plain HTTP is out of v1** (round 1 review, below): a request that isn't CONNECT is refused (`plain-http`), and an
  entry with `http` can't be signed. Sections 1 and 2 are written as built.
- **An ask that ends without an allow** is a `net-refused` row (`ask-no`, `ask-unanswered`, `ask-gone`).

### Round 1 review (20 Dec 2026): the fixes, and what each touches

Written before each fix was made (the review's findings are H1, M1 to M3 and L1 to L8):

- **H1, M1, L7 (first part): plain HTTP is out of v1.** Every host the first user needs is HTTPS, and plain HTTP is
  where all three findings live. Touches: `net.py` (the `http` field refused at signing, with why; a connection's
  kind is TLS only; the plain-HTTP warning goes), `egress.py` (`_plain`, the hop-by-hop list and the relay's
  one-request mode removed; any request that isn't CONNECT is refused before the daemon is asked, and is a row,
  `plain-http`, with its host where it names one), `allowlist_import.py` (an `http://` or `ws://` URL is left out,
  saying plain HTTP isn't carried, never proposed as `http`), the page (no plain-HTTP tag), the CLI's `add --http`
  and `check --http` (gone), sections 1 and 2 of this design and the design's AL7 and AL8, PREREG (Amendment 1: AL7
  and AL8 now say a plain request is refused; AL17 that `http` is refused at signing), KNOWN_LIMITS, the daemon's
  README, D24, the Hermes card, and the tests (`test_allowlist_proxy.py` AL7 and AL8, the judge's forms, the import's
  fixtures). The review's H1 and M1 probes are run again and must come out refused.
- **M2: the door's wall keys on no source port.** The proxy user's answers to the agent go out under `ct direction
  reply` on the loopback, as the broker's wall does, never `tcp sport 788`. Touches: `door/deploy/agent-wall.nft`,
  `agent-wall-check` (the rule it requires), the door's M5 test, `test_allowlist_wall.py`, and a new test that sends
  real packets through both shipped walls in a network namespace of its own (the agent's user, the proxy's user and
  another user, to 781 to 788 and an outside address, with and without a source port of 788). `door/` changes, so the
  door is pinned again.
- **M3: upgrading a box.** The walls name `trigpoint-egress`, which nft can't load before that user exists, and
  `agent.service` required `egress.env`. Touches: `agent.service` (`EnvironmentFile=-...egress.env`: optional; with no
  file the agent has no proxy, so no outside host), the door's README (a new "Upgrading a box installed before the
  allowlist" block: the user first, then the wall), broker/DEPLOY.md's upgrade block (the same, before its wall
  load), daemon/DEPLOY.md, the Mac VM's steps (the docs' blocks), and a test that upgrades the release candidate's
  units in a scratch root (its own mount and network namespaces, a copy of `/etc`), from the docs' own blocks.
- **L1**: KNOWN_LIMITS says plainly that once the TLS handshake starts, the stream to the signed host and port
  carries whatever the agent sends. Touches: KNOWN_LIMITS, the daemon's README, section 2 here.
- **L2**: `::/96` (IPv4-compatible), `::ffff:0:0:0/96` (SIIT) and the cloud metadata addresses that are public
  (168.63.129.16, Azure's) are never public and never signable. Touches: `net.py`, both walls' sets (`::/96` takes
  the place of `::/127`, which it holds), `agent-wall-check`, the tests.
- **L3**: the importer never prints a URL's user part, whatever it holds: a host is what follows the authority's
  last `@`, and a URL with a placeholder in its authority is shown as such, with no host. Touches:
  `allowlist_import.py`, the import test (the review's canary).
- **L4**: the importer reads no file whose real path is outside the folder it was given, and labels each source by
  its real path. Touches: `allowlist_import.py`, the import test (a linked folder).
- **L5**: names under private-use suffixes (`internal`, `local`, `localhost`, `localdomain`, `lan`, `home.arpa`,
  `intranet`, `corp`, `home`, `private`, `svc`) can't be signed and aren't proposed, by the import, the page's item
  or `--from-record`. Touches: `net.py` (`parse_key`, `proposable`), the import, the tests.
- **L6**: refusals lost while the daemon was away are told as one `lost` count when it answers again; a fault in a
  connection closes it at once with an `error` row (and `_connect`'s unbound socket is fixed); a row slot is given
  back only to the minute the connection opened in. Touches: `egress.py`, `net.py`, the proxy tests.
- **L7 (second part)**: a change proposed from the command line keeps each line's sources, and the page shows them.
  Touches: `core.py` (`net_change`'s kept lines), the CLI, the Mac's `propose-list` (sources pass, as plain text,
  bounded), the page, the e2e test.
- **L8**: the example list signs no documentation address; AL5's own-address case uses a public address the proxy is
  told is its own. Touches: this design, `test_allowlist_proxy.py`, PREREG's Amendment 1 (AL5's case).

Made as written, with these differences found on the way:

- **A fault counts the whole lease.** What moved on a connection that ends in a fault in the proxy can't be known,
  so the daemon counts the whole of its leases, as it does for a proxy killed mid-connection (KNOWN_LIMITS says so).
- **The lost refusals are one `net-refused` row**, `why: lost`, with their `count` on it.
- **The judge's `kind` refusal is gone**: the daemon's route takes `tls` only (anything else is a bad request), and
  the proxy refuses plain HTTP before it asks, so the judge never saw another kind.
- **A request with a bare CR or LF inside a line** is refused as a bad request before anything else.
- **The packet test** sets up its namespace's network with the kernel's ioctls (a TUN device takes the outside
  address's SYN), since this bench has no `ip` command; it tells a drop from a let-out SYN by reading the TUN device.
- **The upgrade test's `systemctl`** is a stand-in that runs each unit's own ExecStartPre lines (and the wall's
  oneshot ExecStart and ExecStartPost), never a server; the door README's `git pull` is stood in for by copying this
  checkout's files.
- **AL29 and AL30** are new pass lines in PREREG's Amendment 1 (the upgrade, and the record's gaps), with AL18 and
  AL23 added to.
- **The release scan** allows Azure's platform address and the private names the allowlist refuses, in the files
  that name them (`tools/scan_allow.txt`).

### Round 2 review (20 Dec 2026): the fixes, and what each touches

Written before each fix was made (the review's findings are M1, M2 and L1 to L6; it found no way out without a
signature):

- **M1: a counted connection is on the record within the hour.** `rows_per_min` thins out only the rows for
  connections starting; a connection still open an hour on gets its hourly `still_open` row whether its start was a
  row or a count, and from then on it is a row connection (its closing row too). Touches: `net.py` (`_roll`), the
  judge test (the reviewer's case: 61 connections in a minute, the last kept open three hours), README and section 4
  here (the wording), PREREG Amendment 2 (AL13 added to).
- **M2: the owner chooses each line, and sees which ones the agent could have written.** The import marks each source:
  a file the agent can write (the file, or a folder above it, belongs to a user other than root and the one running
  the import, or is writable by a group or by anyone), a host the agent tried (`--from-record`), or the owner's own
  (a file only root or the owner can write, or a line the owner typed). A line whose sources are all the agent's
  starts unticked, marked "from a file the agent can write" or "the agent tried this". Touches:
  `allowlist_import.py` (the mark, the table, the JSON's `marks` and `ticked`), the CLI (`import --propose` and
  `propose` sign the ticked lines only, `--tick HOST` adds one; the page keeps every line), `core.py` (the pending
  change keeps each line's mark), the page (each pending line its own tick, as the tried item has; the decision is
  opened with the ticked lines only), the Mac's `propose-list` (passes the marks), the door README's box command
  (the agent can write those files: read the list), the daemon README, section 3 here, PREREG Amendment 2 (AL31: an
  injected host rides along with real ones and isn't signed unless ticked), the import test and the page e2e.
- **L1: model APIs are never offered.** The daemon's tried list and `net/record`'s proposals leave a model API's host
  out, as the CLI does (in `net/record` it is left out, with why). Touches: `net.py` (`refuse`, `record_hosts`), the
  judge test.
- **L2: the importer echoes nothing that isn't a host.** A URL's authority is parsed strictly: an `@` anywhere after
  the scheme that isn't in the authority, or an authority that isn't exactly `HOST[:PORT]` after its last `@`, makes
  the URL "(a URL that doesn't parse cleanly)", left out, never shown. A `.env` value is read only under the names the
  docs give (`_URL`, `_BASE_URL`, `_HOST`, `_ENDPOINT`, `_API_BASE`) or the known login names; a value under any
  other name is never read, so never printed. `--hosts` says "line N isn't a host" and never echoes it; a value
  that isn't a host is "(not a host)". Touches: `allowlist_import.py`, the import test (the reviewer's fixtures).
- **L3: the checks go through CONNECT.** The proxy's refusals carry `X-Trigpoint-Why` (the reason's kind: the
  daemon's `not-listed`, or the proxy's own), so a check can tell a refusal the daemon judged from one made because the
  daemon can't be asked. The door README's check, the VM's `egress-refuses` and `egress-door`, and `ck_door_4c` ask
  for an unsigned host and for 127.0.0.1:784 over HTTPS and look for `not-listed`. Touches: `egress.py` (`_answer`,
  `_Told`), the door README (and the Mac steps' hashes), `vm-checks.sh`, `provision.sh`, a bench test that runs the
  README's check against the proxy and a daemon (an unsigned host and the door refused, a signed fake host allowed,
  and the check failing with the daemon down).
- **L4: a stalled side doesn't stop the renewals.** The relay is non-blocking with a buffer each way, reading a side
  only while the other's buffer is empty, so it renews (and a pause or a limit cuts) within the lease however the
  agent or the host reads. The daemon keeps a connection whose lease ran out unanswered (its `open_max` slot held,
  its whole lease counted) until the proxy closes it or starts again, refuses its renewal, and writes its row then,
  with what the proxy says moved beside what was counted. Touches: `egress.py` (`_relay`), `net.py`
  (`_expire_leases`, `more`, `close`, `_row`), the proxy test (the reviewer's stalled reader), KNOWN_LIMITS, PREREG
  Amendment 2 (AL16 added to).
- **L5: AL26's table is loaded in a network namespace of its own.** The walled client's direct connection is tried in
  its own namespace, with a fake host there; the refusal by the proxy as unlisted, which needs no wall, is tried as
  before. Touches: `test_allowlist_proxy.py`, the daemon README's tests line, PREREG Amendment 2 (AL26).
- **L6**: the design's connection cap says what the code does (256 at once, all told); the `.env` names as in L2;
  AL29 starts from 6f7545d, the release candidate. Touches: this design, `test_allowlist_upgrade.py`, PREREG
  Amendment 2 (AL29's commit).

Made as written, with these differences found on the way:

- **A cut drops what the kernel still holds.** With a buffer each way, bytes counted were already sent into the
  kernel; a cut connection is now reset (`SO_LINGER` 0) rather than closed, so the agent doesn't read megabytes queued
  before a pause.
- **Nothing ticked opens no decision.** `--propose` with every line unticked keeps them on the page and opens no
  decision; the daemon checks every proposed line can be signed, ticked or not, before it keeps any.
- **Signing on the page ends the pending change.** The unticked lines are then dropped (they stay in the import's
  output and the record); a new proposal brings them back.
- **The checks' curl takes `--noproxy ''`**, so a `NO_PROXY` in root's environment can't send it round the proxy.
- **The packet test, the upgrade test and AL26** load tables only in namespaces of their own; the stalled-reader
  test uses a stand-in for the daemon's link with 6 s leases, as the reviewer's probe did.

### Round 3 review (20 Dec 2026): the fixes, and what each touches

Written before each fix was made (the review's findings are M1, M2 and L1 to L5; it found no way out without a
signature). Both mediums came from guessing from file ownership whether the agent could have written a source: the
guess can be raced through links (M1), and on a Mac's shared project folder the agent's writes belong to the owner
(M2). So the guess goes:

- **M1, M2: every imported host starts unticked; only a host the owner types starts ticked.** Every source of
  `allowlist import` (files, folders, `--from-record`, the Mac's `propose-list`) proposes lines to read and tick, never
  ticked; `allowlist add HOST` on the command line, `--tick HOST`, and a host typed on the page are the owner's own and
  start ticked. The page offers "Tick all from SOURCE" for each source (a file, or the record), so a long import is a
  click or two, and no line goes in without one. The source labels stay; `who_wrote`, the marks and their code go.
  Touches: `allowlist_import.py` (the origin of each line, in place of the mark), the CLI (`import --propose` and
  `propose` open no decision unless a line is ticked with `--tick`; `add` passes its line as typed), `core.py` (the
  pending change keeps each line's origins and which were typed), the server's `net/change`, the page (the source
  buttons; a host typed on Limits), the Mac's `propose-list` (origins pass, bounded; marks go), the door README, the
  daemon README, section 3 here, KNOWN_LIMITS, PREREG Amendment 3 (AL19, AL31), the import test and the page e2e.
- **L1: nothing but a parsed host is printed or put in the JSON.** A wildcard shows as `*.` and the rest only when
  the rest parses as a host, else "(not a host)"; a WebFetch rule, an MCP server's name, a key path and a `.env` name
  other than the known login names are never echoed: the sources say "a WebFetch rule", "an MCP server's URL", "a URL
  in the config", "a URL setting", with the file and line. Touches: `allowlist_import.py`, the import test (the
  reviewer's canaries).
- **L2: the pause is checked again before the outside connection opens and before the first bytes go up.** The proxy
  asks the daemon (`egress/more`, which judges the place, the pause, the list and the limits again) after the
  ClientHello and the lookup, before it connects, and again right before it sends the first bytes; the lease's clock
  starts from the daemon's last answer. Touches: `egress.py` (`_tunnel`, `_relay`), the proxy test (the reviewer's
  9-second case), README, PREREG Amendment 3 (AL16 added to).
- **L3: the broker's wall check requires the proxy's rows.** `trigpoint-wall-check egress` checks the table as
  `table` does, then that its out chain has the agent's marked row to 788 and the proxy's user's rows exactly, in
  order, as `agent-wall-check` does for the door's wall; the broker-wall egress unit runs it. Touches:
  `broker/trigpoint_broker/wall.py`, `daemon/deploy/trigpoint-egress.service` (and its comment), the design's section
  on the broker, a test.
- **L4: one `_whole`, bounded at 2^53-1**; a limit past it is refused, naming the entry. Touches: `net.py`, the judge
  test.
- **L5: model APIs by name and by suffix,** checked against the providers' own docs, and a change that would sign one
  says so before it is signed (the page, above the signature; the CLI, before its decision), wherever the line came
  from. Touches: `net.py` (`model_api`, the list), `core.py` (`net_change`'s warnings), the page, the CLI, the judge
  test, PREREG Amendment 3 (AL14 added to).

Made as written, with these differences found on the way:

- **A name with no dot** (it can't be signed) is shown as "(not a host)", as anything else that may be any text.
- **`--tick HOST` counts as typed**: it is the owner naming the line on the command line.
- **The model-API list** also has Perplexity's, Moonshot's, MiniMax's, Hugging Face's router, Cerebras's and
  DeepInfra's API hosts (the review named the first four); Bedrock's forms take any `bedrock...` first label, so
  `bedrock-mantle` and `bedrock-agent-runtime` are caught too.
- **The second check before the first bytes** cuts the connection (`cut: WHY`, a row with nothing sent) rather than
  refusing it, since the outside connection is open by then.

### Round 4 review (20 Dec 2026): the fixes, and what each touches

Written before each fix was made (the review's findings are M1, M2 and L1 to L3; no way out to an unsigned host but
through a signed host's CDN, M2):

- **M1: a close is never lost while the daemon is away.** The proxy keeps the closes the daemon didn't take in a
  queue (a bounded number, oldest dropped past it), and retries them with backoff; any time the daemon can't be
  reached it forgets it said hello, so when the daemon answers again the proxy says hello first and then sends the
  whole queue. As a backstop, the daemon closes a connection whose lease ran out with no word from the proxy: its
  whole lease counted, its ending row saying so plainly (`cut: lease ran out with no word from the proxy`), its open_max
  slot freed, no more `still_open` rows. A close that comes later is one `net-late-close` row on the same connection
  id, with what the proxy says moved, and changes no count and writes no second ending row. This replaces round 2's
  L4 hold, which kept the slot until the proxy closed: the proxy now always closes or is restarted, so the hold only
  ever kept a slot for good. Touches: `egress.py` (`_close`, `_teller`, every place the daemon isn't reached),
  `net.py` (`_expire_leases`, `close`, `more`), the AL11 test (the close of the connection it cuts), a test of the
  review's restart case, the judge test, KNOWN_LIMITS, PREREG Amendment 4.
- **M2: Encrypted Client Hello is refused.** A ClientHello carrying `encrypted_client_hello` (0xfe0d) or the older
  ESNI extension (0xffce) is refused (`ech`, "the client hid the name it asked for (ECH)") before anything goes
  upstream, and is a row. KNOWN_LIMITS says a signed host behind a shared CDN can still front for others on that CDN
  in ways the proxy can't see, so sign the narrowest name you can. Touches: `egress.py` (`client_hello_sni`), the
  proxy test (a crafted hello for each extension), KNOWN_LIMITS, section 2 here, PREREG Amendment 4.
- **L1: no file's text reaches the owner's terminal raw.** Everything `allowlist import` and `propose` print (the
  table's cells, labels, file names, notes) goes through `shown()`: control characters and ESC show as visible
  escapes. Touches: `cli.py`, the import test (the review's file name).
- **L2: one key for a host.** The design allows ports other than 443, so an entry written `HOST:443` stays valid and
  means `HOST`: the daemon reads the list by its normal keys (`key_of`) everywhere: what `GET net` shows (so `allowlist
  check`, `show` and the Limits page), today's counts, the pending change, and `add` and `remove` (which find the line
  however it was written). Touches: `net.py` (a canonical view of the hosts), `core.py` (`net_view`, `net_pending`,
  `net_change`), the page's Limits section, the judge test (the five paths with `:443`).
- **L3: the model-API list grows, and says it is a best effort.** GitHub Models, Azure's model inference host,
  NVIDIA's API catalogue, Alibaba's DashScope (and its international host), SambaNova, Hyperbolic, Replicate, AI21,
  Zhipu, Cloudflare's AI Gateway, Bedrock in China, and others checked against their docs; the warning, the README
  and KNOWN_LIMITS say the list can't be complete. Touches: `net.py`, `core.py`'s warning, the judge test, the docs.

Made as written, with these differences found on the way:

- **The expiry row says "cut: lease ran out with no word from the proxy"** (no comma: a row's `ended` takes letters,
  digits, spaces and `:._[]-` only).
- **A renewal of a connection closed by its lease's end is refused `lease-ran-out`**, so a proxy that comes back late
  cuts it at once; its close is then the late close.
- **A change that adds nothing new is refused** ("on the allowlist already"), where the disc would otherwise refuse
  it as no change; with `--tick`, every ticked line signed already opens no decision.
- **The model-API list** also has Zhipu's `api.z.ai`, SiliconFlow's, Novita's, Voyage's, Featherless's and Reka's API
  hosts; GitHub Models' docs say it retired in July 2026, and its hosts stay on the list.

### Round 5 review (20 Dec 2026): the fixes, and what each touches

Written before each fix was made (the review's findings are M1 and L1 to L5; no way out to an unsigned host):

- **M1: the backstop doesn't count the daemon's own downtime.** When the daemon starts, every connection still open
  on its record gets a fresh grace from the start, as if its lease had just been given: the backstop fires only once
  that has run out with no word, 3 leases and a minute after the start (150 s: well over one lease, 30 s, plus the
  proxy's longest backoff, 8 s, for its hello and its kept closes). And a late close refunds: today's counts for the
  connection drop from the whole lease the backstop charged to what the proxy says moved (never raised; the drop at
  most what the backstop added; only on the same day), and the one `net-late-close` row carries the corrected
  figures. Touches: `net.py` (`NetGate.__init__`, `_expire_leases`, `_late_close`), the judge test (the review's
  outage: down past a lease, the proxy's close arriving as an ordinary `cut: daemon` close; and the refund),
  KNOWN_LIMITS, the daemon README, D24, PREREG Amendment 5.
- **L1: an imported line that can't be signed is never proposed.** Every candidate line goes through the signing
  path's own parse (`parse_key` of its key); one that doesn't parse (port 0, past 65535, junk) is left out as "(not a
  host)" with its file and line. And `net_change` drops a line it can't sign, saying which and why, and keeps the rest,
  so one planted line can't block the owner's hosts. Touches: `allowlist_import.py` (`Found.host`), `core.py`
  (`net_change`), the CLI (the dropped lines), the import test (the review's probe).
- **L2: anything outside printable ASCII in a label is a visible escape,** on the CLI (`esc()`) and on the page
  (the daemon's `_sources` and `_origins`, so the "Tick all from" buttons too): a U+2215 in a file name shows as
  `\u2215`. Touches: `net.py` (one `esc()` both use), `allowlist_import.py`, `core.py`, the import test and the
  page e2e (the review's file name).
- **L3: the ClientHello is put together from its records before it is judged:** each record's header and the
  handshake's own header checked apart, a hello over one-byte records or many records read whole, the true reason
  given, and a hard cap on what is read (64 KB of records, 16 KB of hello). Touches: `egress.py`
  (`client_hello_sni`), the proxy test (the review's one-byte first record, and a hello over three records).
- **L4: `--tick` takes the one key** (`HOST:443` is `HOST`, upper case is lower). Touches: the CLI, the import test.
- **L5: the docs name every row and refusal the code writes**: the daemon README and D24 get `ech`, the backstop and
  its grace, `net-late-close` and its refund; section 3's `--from-record SINCE` becomes `--from-record` (it takes no
  time); and the docs are searched for other names the code no longer uses. Touches: the daemon README,
  DAEMON_SPEC_V01.md D24, this design.

Made as written, with these differences found on the way:

- **The grace is the backstop's own 150 s** (`EXPIRE_S`, three leases and a minute), given again from the daemon's
  start: one number, longer than the lease (30 s) plus the proxy's longest backoff (8 s) plus a margin.
- **A refund is kept to the day it was charged**: a late close on a later day refunds nothing, since that day's counts
  started again; its row still has the counted and corrected figures.
- **A change of typed lines that are all unsignable is refused**, naming why, where a kept change drops them and goes
  on.
- **The most read for a ClientHello is now 64 KB of records** (16 KB of hello), so a hello over many small records is
  read whole; past it, `too-long`.
- **`esc()` lives in `net.py`**, used by the import's table and the daemon's labels for the page alike; the import's
  JSON keeps a file's name as JSON escapes it, and the daemon escapes it again before the page shows it.

### Round 6 review (20 Dec 2026): the fixes, and what each touches

Written before each fix was made (the review's findings are L1 to L7, and two notes; no high, no medium, no way out):

- **L1: a refund follows only counts the proxy measured.** The proxy's byte counters live outside the relay, so a
  fault in it still knows what moved, and every close the proxy sends says `measured`. A fault's close with measured
  counts counts what moved; one that can't vouch for its counts (no `measured`) counts the whole lease and, late,
  refunds nothing. Touches: `egress.py` (`_tunnel`, `_relay`, `_close`), `net.py` (`close`, `_late_close`), the judge
  test (the review's probe), KNOWN_LIMITS.
- **L2: a refusal after the daemon's yes, closed late, is a refusal.** It is a `net-refused` row (the refusal counts
  and `--from-record` see it, as on time), its lease refunded to nothing (nothing moved), and the late row says it
  was a refusal. Touches: `net.py` (`_late_close`), the judge test.
- **L3: the 256-line cap is on what is signed, not on what is proposed.** A proposal keeps every line for the page
  (4,096 at most kept, the typed and ticked lines first, with a note of how many were left out), says plainly that a
  list signs 256 lines at most, and the decision for the ticked lines opens whatever the proposal's size. The Mac's
  `propose-list` passes up to 4,096 lines rather than refusing past 256. Touches: `core.py` (`net_change`), the CLI,
  the page (the note), `provision.sh`, the judge test (257 planted lines and the owner's host).
- **L4: the ClientHello is read once.** A reader keeps its place (the next record's offset and the handshake so far)
  across recv calls, so each byte is looked at once; a hello over more than 64 records is refused `too-long`.
  Touches: `egress.py` (`HelloReader`, `_read_hello`), the proxy test (the review's probe, under 100 ms of CPU).
- **L5: no IPv6 form that carries an IPv4 address.** The proxy refuses NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`),
  6to4 (`2002::/16`), Teredo (`2001::/32`) and the mapped and translated forms outright, without judging the inner
  address, and both walls drop them for the proxy's user, both checks requiring them. Touches: `net.py`
  (`addr_refused`), `door/deploy/agent-wall.nft`, `agent-wall-check`, `broker/deploy/wall.nft`, `wall.py`,
  broker/DEPLOY.md's copy, the tests (a wall without them fails), the door's pin.
- **L6: `esc()` is one to one.** A backslash shows as `\\`, so no file name can show as another's escape; a label cut
  for length keeps a digest of the whole, so two long names never share one. Touches: `net.py` (`esc`), `core.py`
  (`_sources`, `_origins`), the import test and the page e2e (`h\xf4tes.txt` beside `hôtes.txt`: two labels, two
  buttons).
- **L7: `propose --tick` says so when the daemon drops the ticked line**: no decision, why, exit 1, no traceback.
  Touches: the CLI, the import test.
- **Note 1: an unreadable `net.json` fails closed.** The daemon keeps the file as it is, refuses every connection
  (`state-unreadable`, a row) and says so, until the owner moves it aside or fixes it; it never starts the counts
  again by itself. Touches: `net.py`, `core.py` (the view), the judge test, the daemon README.
- **Note 2: the start-up grace is given once.** Each open connection's grace is kept the first time the daemon
  starts after its lease ended, and reused at every later start, so restarts can't hold the backstop off. Touches:
  `net.py` (`NetGate.__init__`, `more`), the judge test (a restart every 60 s for 5 minutes).

Made as written, with these differences found on the way:

- **Every close the proxy sends says `measured`**: its meter counts whatever ends the connection. A close without it
  (none the proxy sends now) can't vouch for its counts: on time a fault's counts the whole lease, late nothing is
  refunded.
- **A late refusal writes both rows**: the `net-refused` row the refusal counts and `--from-record` see, and the
  `net-late-close` row with the refund (its `refused` field naming the kind), so the record shows the correction.
- **The Mac passes labels up to 1,024 characters** for the daemon to cut with a digest, where it cut them at 200.
- **A hello read in 1-byte records** is now refused `too-long` past 64 records, where round 5 read it whole.
- **The unreadable state's refusals are kept in memory only** (50 distinct rows at most, as other refusals), since
  the state file is never written while it can't be read.

### Round 7 review (20 Dec 2026): the fixes, and what each touches

Written before each fix was made (the review's findings are L1 to L3, and four notes; no high, no medium, no way
out):

- **L1: the command line never sends a proposal the owner's API refuses.** `_net_propose` builds the body itself
  and trims it to fit: the ticked lines first, then the rest in order, up to 4,096 lines and under the owner's API's
  body cap (300,000 bytes), each source and origin cut to 1,024 characters (with a digest of the whole when cut). It
  says how many lines were left out and why. The ticked lines' decision always opens. A body the API refuses as too
  large (HTTP 413) is said as that, never as "isn't the daemon"; the CLI also says so before sending one. Touches:
  the CLI (`_net_propose`, `_call1`), the import test (1,000, 3,000 and 10,000 planted lines with `--tick
  owner.example`, against a running daemon).
- **L2: the refusals while the state can't be read are counted.** In memory, bounded: the refusals by reason, the
  first 50 hosts with a count each, the hosts past them (counted to 4,096), the repeats and the refusals past the 50
  rows. The page and `status` show them. When the state is back (mended, moved aside, or reset with the new
  `allowlist reset-state`), or the daemon stops, one `net-unreadable` row has the totals. The daemon looks again at
  the file every tick while it can't read it, so a mend or a move needs no restart. A close or the proxy's hello
  while the state can't be read is answered "retry later" (`retry: true`), so the proxy keeps the close, as when the
  daemon is down, and tells it once the state is back. The proxy's own refusals while the state can't be read are
  counted the same way. Touches: `net.py` (`NetGate`), `core.py` (the views, the reset), `server.py` (the reset
  route, the stop), `egress.py` (`_close`, `flush_closes`, the hello), the CLI (`status`, `reset-state`), the page,
  the judge and proxy tests.
- **L3: a label can't be forged, and the buttons don't group by label.** A name that isn't cut has any `...#` in it,
  and a `#` before 12 hex digits at its end, shown as `\x23`, so no uncut label looks like a cut one. Each origin
  also gets an id, 32 hex digits of the SHA-256 of its whole text (worked out by the command line, which has the
  whole), and the page's "Tick all from" buttons group lines by that id, the label only shown. Touches: `net.py`
  (`label`, `origin_id`), the CLI and the Mac's `propose-list` (the ids), `core.py` (`_origins`, the pending's
  `origin_ids`), the page, the import test (the review's probe) and the page e2e.
- **N1: a network's own NAT64 prefix can't be listed.** KNOWN_LIMITS says so plainly. No code.
- **N2: the walls drop what the proxy refuses, where that is cheap.** Both walls and both checks add
  `192.88.99.0/24`, `fec0::/10` and `3fff::/20`, and `2001::/32` becomes `2001::/23` (all of it, as the proxy
  refuses); `3fff::/20` is added to the proxy's own list too, so it doesn't rest on Python's tables. Touches:
  `agent-wall.nft`, `agent-wall-check`, `broker/deploy/wall.nft`, `wall.py`, broker/DEPLOY.md, the wall tests, the
  door's expected listing, the Mac's pinned listing, the door's pin.
- **N3: a signed name is looked up as an absolute name** (with a trailing dot), so it never falls back to the box's
  search domains. Touches: `egress.py` (`_resolve`), the proxy test (a fake resolver that applies a search domain).
- **N4: counts that start again say so.** When the daemon starts with no `net.json` and it isn't the first start,
  or after the state is moved aside or reset, a `net-counts-restarted` row says the counts started again and why.
  KNOWN_LIMITS says what is written. Touches: `net.py`, `core.py` (whether it is the first start), the judge test.

Made as written, with these differences found on the way:

- **Trimmed, not sent in parts.** With the sources and origins an import gives (a path and a line each), about 780
  lines fit in one call, so the page's 4,096 is seldom reached from the command line; the note says how many lines
  were left out, and a second import from fewer places shows the rest. The command line also refuses, before sending,
  any owner's call over the cap (exit 2).
- **The Mac cuts long sources and origins with a digest too** (1,024 characters, as the command line does), and
  passes each origin's id from its own import.
- **The daemon looks at an unreadable file again each tick**, so mending or moving it needs no restart, and
  `allowlist reset-state` is new. A daemon stopped cleanly writes the spell's totals; one killed outright loses the
  count past its first 50 rows (KNOWN_LIMITS says so). The proxy's own refusals told meanwhile are counted the same
  way, under their own reasons.
- **The first start is known by a mark in the daemon's own state** (`net_seen`), and `net.json` is made at the first
  start, so a later start without it is told apart. A box upgraded to this version with no `net.json` counts its
  first start as the first.
- **A proposal kept before this version has no origin ids**: the page then groups its buttons by label, as before.
- **The walls list `fe80::/10`, `fec0::/10` and `ff00::/8` as one range** (`fe80::` to the end), since nft merges
  adjacent ranges and lists them so; `3fff::/20` is in the proxy's own list too.

### Round 8 review (20 Dec 2026): the fixes, and what each touches

Written before each fix was made (the review's findings are L1 to L7, and a note; no high, no medium, no way out):

- **L1: the proxy's own refusals are told while the state can't be read.** Hello answered "retry later" still lets
  the proxy send its refusals (not its closes), and the daemon counts them in the same bounded counters, answering
  ok, so the spell's counts and its `net-unreadable` row include them. Touches: `egress.py` (`say_hello`, the
  teller), the proxy test (the review's probe, part B: 3 plain HTTP and 1 CONNECT are 4).
- **L2: a 413 the daemon didn't prove is "isn't the daemon"**, as any unproved answer; only a proved 413 is "too
  large". Touches: the CLI (`_call1`), the import test (`pause` against a listener answering 413).
- **L3: no one file crowds the others off the page.** The unticked lines are sent interleaved across their source
  files, one line from each file in turn, each file in its own order; the files in the order of what they are (the
  owner's plain lists, then the agent's configs, then the record, then code read for URLs) and then as read. The note
  names each file whose lines were cut, with how many were kept and how many left out. Touches: the CLI
  (`_net_propose`, the import's file order, its `--json` file), the import test (the review's probe, part C: 5,000
  planted hosts in one file beside the owner's file of 10: all 10 reach the page).
- **L4: the Mac trims as the command line does.** `propose-list` no longer refuses past 4,096 lines: it passes the
  proposal on, bounded only to what it can read, and the daemon's command trims and interleaves it. Touches:
  `provision.sh`, the import test (the Mac's step run on 5,000 lines).
- **L5: the unreadable check is made under the lock** in `open()` and `refuse()`, and again inside the counting,
  so a refusal decided as the state came back is an ordinary refusal row (`state-unreadable`), never a 500. Touches:
  `net.py`, the judge test (the review's forced interleaving).
- **L6: a connection open when the state is reset or moved aside still gets its end on the record.** The proxy's
  close also says the host and port. A close for a connection the daemon doesn't know (and hasn't just closed) is
  one `net-orphan-close` row with what the proxy measured, counted into today, and answered ok. While the state
  can't be read the daemon notes which connections the proxy still has (their renewals and closes, 4,096 at most),
  and `net-counts-restarted` says how many. Touches: `egress.py` (`_close`), `net.py` (`close`, `_late_close`,
  `_broken_refusal`, `_back`), the judge test and the review's probe.
- **L7: `5f00::/16` (SRv6 segment ids) is refused, and the dummy prefix `100:0:0:1::/64` too**: both are in IANA's
  special-purpose registry as not globally reachable, and Python takes both as global. The proxy's list has them,
  and both walls and both checks (`100::/64` and `100:0:0:1::/64` written as `100::/63`, since nft would merge them).
  Touches: `net.py`, the walls, the checks, the wall tests, the door's expected listing, the Mac's pinned listing,
  the door's pin.
- **Note: the pre-registration says what it is.** PREREG's header says the base block (AL1 to AL28) was hashed
  before the code, and the amendments were written beside each round's fixes and hashed when committed: not
  pre-registration in the strict sense. The old hash lines stay as they are; Amendment 8's block says the same.
- **Out of scope here: the broker's squid rows** drop `fe80::/10` and `ff00::/8` in IPv6 but not `fec0::/10`
  (section 8 lists it for the broker).

Made as written, with these differences found on the way:

- **The files' order**: the owner's plain lists (`--hosts`) first, then the agent's configs (Hermes, Claude Code, MCP
  files), then the record, then code read for URLs; within a kind, as first met. The import's `--json` file carries
  each file's kind (`origin_rank`); one made before this version has none, and its files go as first met.
- **While hello gets "retry later" the proxy says it every second**, rather than backing off, and tells its refusals
  each time.
- **A proved 413 can't come from this daemon** (it refuses a body too large before it reads the proof); the CLI keeps
  the words for one that is proved, and refuses before sending any body over the cap.
- **An orphan close counts its bytes into today** (the host's and the total), not a connection: its start was
  counted in the state that is gone. The daemon keeps the last 1,024 connection ids whose end is on the record, so a
  close told twice is taken once; one that is a refusal (`refused: KIND`) is written as a refusal.
- **How many connections were open at a reset** is what the proxy showed while the state couldn't be read (its
  renewals and closes, 4,096 at most). A start with no `net.json` can't know it, and its row doesn't say.
- **The Mac reads a proposal of 200,000 lines at most** before passing it on.

### The refused hosts on the page, unticked (the maintainer's decision, 20 Dec 2026)

The owner's decision: "Refused hosts must show up on the page unticked so the owner can tick them." Until now the
owner ran `allowlist import --from-record --propose`, or opened one item under Needs you. Written before it is built:

- **Where they come from.** Each refusal as unlisted (`not-listed`, or `port`: on the list on another port) is a
  host on the list, kept in the daemon's allowlist state as the refusal is written (the same refusals the rows and
  counts carry, and `--from-record` reads): its count, first and last time. Refusals for a pause, a limit, an address
  or anything else aren't. 200 hosts are kept, the most recent; a host past that takes the place of the one refused
  longest ago, never of a line the owner has ticked, and the list says how many hosts were dropped.
- **On the Limits page**, a section of its own, most recent first: each host:port with how many times it was refused
  and when last. Every line starts unticked. A line that can't be signed (a private, loopback or local name or
  address, a wildcard...) says "can't be signed" and why, with no tick. A model's API host has its warning beside it.
  Every label goes through `esc()`.
- **Ticks are the owner's, kept by the daemon.** Ticking or unticking a line is a call the page makes; the daemon
  keeps the ticked lines (256 at most, what a list can sign), for the refused hosts and for a change proposed from
  the command line alike, so a flood can't drop a ticked line and a reload keeps the ticks. A line the owner typed
  starts ticked, as before; nothing else does, and nothing is signed without the owner.
- **One signature for everything ticked.** The section's button (and the pending item's) opens one caps decision
  adding every ticked line, the refused hosts' and the proposed ones', shown line by line before it is signed.
- **Signed, a host leaves the list** (when the daemon next looks, at most 5 seconds on, and whenever the page asks);
  removed later and refused again as unlisted, it comes back, unticked, counted from then.
- **Today** has one plain line, "N hosts the agent tried aren't on the allowlist", linking to the section: no longer
  an item under Needs you, and never a push.
- **`allowlist show`** lists the same hosts under their own heading, with the same marks.
- **Bounded and quick**: the list is 200 lines at most, its view is built from the kept state (never by reading the
  record), and a flood of refusals costs each refusal a look over those 200 at most.

Touches: `net.py` (the kept hosts, their eviction, the view, the prune on signing), `core.py` (the ticks, the views,
`net_change` for typed lines), `server.py` (`net/tick`), the page (Limits' section, Today's line, the pending item's
ticks), the CLI (`show`, `status`), the judge, import and e2e tests, the docs and PREREG Amendment 9 (AL37).

Made as written, with these differences found on the way:

- **A model's API host takes no tick**, shown with its warning and a word that typing it signs it anyway (its warning
  shown first): the round 2 review's L1 kept it from a one-click tick, and the import leaves it out the same way.
- **Today's count is every host listed**, those that can't be signed too.
- **"Forget the unticked"** clears the kept hosts but the ticked ones; they stay on the record, and `--from-record`
  still lists them.
- **A removal proposed from the command line is ticked the same way** (the daemon keeps it), so one signature takes
  the removals ticked too.
- **The old item under Needs you is gone**: the refused hosts are the Limits section and Today's one line.

### Round 9 review (20 Dec 2026, of the release candidate): the fixes, and what each touches

Written before each fix was made (the review's findings are M1 and L1 to L5; no high, no way out), with one more item
from the candidate's CI:

- **M1: a tick never outlives the change it was for.** When any caps change is recorded (the page, the command line's
  `approval`, any route through the daemon's keeper), every host the change adds or removes loses its tick, add and
  remove alike; the daemon keeps the signed hosts it last saw to tell which moved, and looks again each tick too.
  Touches: `keeper.py` (a hook after a record), `core.py` (the ticks), the judge test (the review's command-line
  route: add, approve, record, remove, approve, record, refused again: back unticked, and not in what is signed).
- **L2: a full list keeps each line 10 minutes under a flood.** Once it is full, a new host takes the place only of a
  line first listed more than 10 minutes ago (and not ticked); otherwise it is counted as left out. A tick is checked
  and pinned under the allowlist's lock, so a tick taken is never then dropped; a tick on a line that has gone says so
  plainly. Touches: `net.py` (`_tried`), `core.py` (`net_tick`), the judge and proxy tests (the review's flood: a line
  seen before the flood can be ticked within its first 10 minutes). Replaced in round 10 (below): a sustained flood kept
  its newest lines in and a needed host out, so the full list now keeps the hosts refused most often.
- **L1: the "left out" line says only what is true**: the record keeps the first 50 refusals as rows and the first 50
  unlisted hosts counted in each run (or day with no run), so some hosts left off may not be listed anywhere.
  Touches: the page, the CLI, the docs.
- **L3: signing leaves any pending change it didn't sign alone.** The page no longer clears a pending proposal after a
  signature: the lines signed leave it by themselves, the rest stay under Needs you until the owner drops them, and
  the signing panel says how many proposed lines stay. Ticked refused hosts and ticked proposed lines are one
  decision, every line shown. Touches: the page, the e2e, the judge test (the review's probe).
- **L4: "refused and recorded" only where it is.** What the agent asks the proxy for and isn't signed is refused and
  recorded; a connection that goes around the proxy is dropped by the wall, with no row (KNOWN_LIMITS). Touches: the
  candidate's README and `mac/trigpoint-vm`, and any other sentence that says more.
- **L5: the DEPLOY files list 788**: broker/DEPLOY.md says the agent's user reaches 782, 783, 784 and the egress proxy
  on 788 (the signed hosts through it); daemon/DEPLOY.md's ports list 788.
- **Also, the upgrade test's base** is the candidate without the allowlist (9f0fca5), not 6f7545d.
- **CI (Node 20): Node's own `fetch` ignores `HTTPS_PROXY`.** It honours it with `NODE_USE_ENV_PROXY=1` from Node
  22.21.0 and 24.0.0 (the box's `egress.env` sets it already); before that, only with an agent such as undici's
  `EnvHttpProxyAgent`. AL24's node case accepts any closed failure where no wall is (refused, no such name, a lookup
  that failed, a timeout), checking that nothing reached the stand-in host, and where Node is new enough a second case
  with `NODE_USE_ENV_PROXY=1` must go through the proxy. KNOWN_LIMITS and the door's README say which clients
  honour the proxy, what Node needs, and that a client that ignores it is dropped by the wall. P10's limit stays.

Made as written, with these differences found on the way:

- **The keeper tells the daemon after every approval it records**, outside its locks, and the daemon compares the
  signed hosts with those it last saw (kept in its state; taken at start, and looked at again each watch tick), so
  any route that records a caps change moves the ticks, the page's, the command line's and a key file's alike.
- **The 10 minutes run from when a line was first listed**; a line listed before this version keeps its time.
- **The review's probe for L3 calls `net/pending/clear` itself**, as the old page did, so it still shows the pending
  change gone; the page no longer makes that call, and the judge test and the e2e show the change waiting.
- **L4's two sentences live only on the candidate** (its README and `mac/trigpoint-vm`): they are fixed there, after
  the merge.

### Round 10 review (20 Dec 2026, of the candidate): the fixes, and what each touches

Written before each fix was made (four lows; no high, no medium, no way out):

- **L1: the full list keeps the hosts refused most often, not the newest.** Each line keeps a count of its refusals
  that halves every 30 minutes (a decayed count). When the list is full, a new host takes the place of the unticked
  line with the lowest count now, the one refused longest ago among equal counts, and never a ticked line. So a flood
  of one-shot hosts pushes out only other one-shot hosts, and a host the agent tries again and again gets a line and
  keeps it. The 10-minute hold of round 9 goes: it kept a sustained flood's newest lines in and the needed host out.
  A tick on a host that was never listed says so; "has gone" only for one that was (the last 256 dropped are kept).
  What is promised, in the README, AL37 and here: a host refused again and again stays listed; a host refused once
  can be pushed out by a flood, unless ticked. Touches: `net.py` (`_tried`), `core.py` (`net_tick`'s words), the
  judge test (the review's probe: a new host a second for an hour, and a needed host tried every minute: listed within
  a few minutes, and kept), daemon/README.md, DAEMON_SPEC D24. Replaced in round 12 (below): an agent naming its own
  hosts was measured pushing out a host refused every 30 s, so the docs now say only that an agent can keep a host
  off the list, or push one off it, by naming its own hosts.
- **L2: a proposed line signed leaves the proposal.** When a recorded caps change adds a line the proposal adds, or
  removes one it removes, the line is taken out of the kept proposal itself (and the proposal goes when it has none).
  Touches: `core.py` (`net_caps_moved`), the judge test (import, tick, sign, remove, sign: not back under Needs you;
  refused again, only on the refused list, unticked).
- **L3: a new proposal joins the one waiting.** `allowlist add`, `remove`, `import --propose` and `propose` add their
  lines to the waiting proposal, keeping its lines (one line a key). If the page's 4,096 forces lines out, the command
  prints which, and the page says so in the proposal's notes. Touches: `core.py` (`net_change`), the CLI, the judge and
  import tests (the review's sequence: an import with three lines waiting, then `allowlist add example.com`: four).
- **L4: a tick reads the ticks under the lock it writes them under**, so two at once both stay. Touches: `core.py`
  (`net_tick`), the judge test (the review's forced interleaving).

Made as written, with these differences found on the way:

- **Three answers to a tick on a host not listed.** The last 256 hosts pushed out are named ("has gone"); every host
  ever listed is in a Bloom filter kept in the state (8 KB), so "was never on the list" is said only when it is so;
  a host in the filter but not among the named says "isn't on the list now: if it was, it has gone".
- **The 10-minute hold is gone altogether**: the count decides.
- **A joined proposal's order**: the new typed and ticked lines, then the lines waiting, then the new rest; past the
  page's 4,096 the last are left out, named by the command and in the proposal's notes. The command line prints the
  notes of `add` and `remove` too ("N lines already waiting stay with these").

### Round 11 review (20 Dec 2026, of the candidate): the fixes, and what each touches

Written before each fix was made (one medium, six lows; no high, no way out):

- **M1: a merge never changes a line already waiting, and the owner signs what is shown.** A new proposal naming a
  key already waiting leaves that line as it is (its fields, sources, typed mark and tick); if its fields differ the
  command says "... is waiting already with other settings; left as it was", and the page's notes say so. Only the
  owner's own typing (`allowlist add` with other settings) replaces a waiting line, and the line replaced loses its
  tick, to be ticked again on the page. The signing panel shows each line whole (host, port, every limit and `ask`),
  and the page's check compares whole lines, key and fields, with what the daemon's change signs; the command line
  shows each proposed line's fields. Touches: `core.py` (`net_change`'s merge), the page, the CLI, the judge test
  (the review's probe), the e2e (a change whose fields differ from what the page shows: not signed).
- **L1, L2: the flood is bounded where hosts enter the list.** At most 10 new hosts a minute enter the refused-hosts
  list; past that a new host is only counted (the page says how many were left off this minute). The decayed count still
  chooses which line goes. How the list fares is measured with the review's probes (floods of 1, 4 and 10 new hosts a
  second; needed hosts refused every 30 s, every minute and every hour), written below as numbers, and the README,
  DAEMON_SPEC D24 and AL37 say only that. Touches: `net.py` (`_tried`), the page, the judge test, the docs.
- **L3: "not on the list" says since when.** The filter of hosts ever listed keeps the time it started (the state's
  start, a reset, a state moved aside, or the first start after an upgrade from a state without one); the answer is
  "was not on the list since TIME". Touches: `net.py`, `core.py`, the judge test (reset-state, moved aside, an old
  state).
- **L4: a full filter is said.** Once many hosts have been listed, "not on the list since" turns into the hedged
  answer; AL37 and the docs say so. No code.
- **L5: typed and ticked lines are never cut.** In a merge, the typed and ticked lines, waiting or new, go first and
  are never left out past the page's 4,096. Touches: `core.py`, the judge test (two large imports).
- **L6: every writer of ticks takes the allowlist's lock**: `allowlist add` (and every proposal's merge),
  `net_caps_moved`, `net_tick`, the drop of a proposal and the view's tidy; the state is written after the lock is let
  go where that keeps it whole. Touches: `core.py`, the judge test (the review's two interleavings).

What a flood did to the list, measured (round 11; in process, the daemon's own judge and clock, a flood of new
names for an hour, a needed host refused at a steady interval; "listed before": refused once just before the flood;
"first refused later": first refused 25 minutes in, 37.3 s into a minute; the share is of 15-second samples from the
list's filling, at 20 minutes, to the hour's end):

| Flood (new names) | Needed host refused | Listed before the flood | First refused later |
|---|---|---|---|
| 10 a minute | every 30 s | listed throughout | listed 11 s after its first refusal, then throughout |
| 10 a minute | every minute | listed throughout | listed 11 s after its first refusal, then throughout |
| 10 a minute | every hour | pushed out within 20 minutes; back at its next refusal | listed, pushed out within 20 minutes |
| 1 a second | every 30 s | listed throughout | listed at its first refusal early in a minute (7.3 s in), then throughout |
| 1 a second | every minute | listed throughout | never listed (the minute's 10 places are taken before 37.3 s) |
| 1 a second | every hour | pushed out | never listed |
| 4 a second | every 30 s or minute | listed throughout | never listed |
| 4 a second | every hour | pushed out | never listed |
| 10 a second | every 30 s or minute | listed throughout | never listed |
| 10 a second | every hour | pushed out | never listed |

So what is said (amended in round 12, L1 and L2): at most 10 new hosts a minute enter, so a full list turns over in
20 minutes at the fastest. An agent can keep a host off this list, or push one off it, by naming its own hosts. Any
host can always be typed, and ticked lines are never pushed out. The table is what was measured for floods of names
each refused once, spread evenly, and says nothing of other floods: round 12's review measured two that do worse
(below). Two of the cases are in the judge test (`test_what_the_list_holds_against_a_flood`, with its `flood_needed`
helper); the rest were run the same way.

Made as written, with these differences found on the way:

- **The owner's own typing marks a waiting line** (`add`, or `--tick`): its settings are left as they were if they
  are the same; with other settings, typing replaces the line, unticked. Replaced in round 12 (below): `--tick` is a
  tick, never typing.
- **An import that ticks a waiting line (`--tick`) opens its decision with the line as it waits**, its settings and
  all.
- **"Not on the list since TIME"**: the filter starts with the state, a reset or a move, or at the first use of a
  state from before it, so the time is always one from which the answer is true; no state gives a bare "never".
  Replaced in rounds 12 and 13 (below): a state from before the filter, and one that kept the filter without its
  start, gave a time at which the host was listed; the filter now starts with every host listed then.

### Round 12 review (20 Dec 2026, of the candidate): the fixes, and what each touches

Written before each fix was made (one medium, six lows; no high, no way out):

- **M1: `--tick` is a tick, never typing.** `allowlist import --tick` and `propose FILE --tick` send their lines as
  ticked, not typed (round 4's "`--tick HOST` counts as typed" and round 11's "`add`, or `--tick`" go). A ticked line
  already waiting is ticked exactly as it waits: its settings, sources and typed mark unchanged, ticked on the page,
  and the decision opened for it signs it as it waits; the command's note says it was left as it was and shows the
  settings it is ticked with. Only `allowlist add` (settings typed on the command line) counts as typing: with other
  settings it replaces the waiting line, the decision opened by that command signs the settings typed, and the page's
  tick for the line goes; the note says both. A new line named by `--tick` starts ticked on the page, as before, and
  isn't marked typed. Touches: the CLI (the body it sends, made by one function the judge test calls too), `core.py`
  (`net_change`'s merge and its notes), the judge test (the CLI's exact body), the import test (the review's probe,
  through the CLI).
- **L1, L2: the docs say only what was measured.** No more mechanism. "At any rate" and "gets on within a minute"
  go; the README, DAEMON_SPEC D24, this design and AL37 say: "An agent can keep a host off this list, or push one off
  it, by naming its own hosts. Any host can always be typed, and ticked lines are never pushed out." The measured
  rows stay as measurements, with the review's two: 10 new names in a burst at each minute's start kept a host first
  refused at 37.3 s into a minute off for 35 minutes; 10 new names a minute, each refused about 100 times as it
  entered and its listed names 4 times a minute, pushed out a host refused every 30 s once the list was full (20
  minutes). Touches: the docs, Amendment 13.
- **L3: the filter starts with the hosts already listed.** When the filter is made for a state that has none (or one
  of the wrong length), every host on that state's list and among its last dropped is put in it first, so "was not on
  the list since TIME" is never said of a host listed at TIME. Touches: `net.py` (`_seen_bits`), the judge test (the
  review's probe).
- **L4: never "since None".** A state with the filter but no start time is given one at its first use (from then on,
  every host listed is in the filter, so the answer is true from that time), and an answer without a time is the
  hedged one. Touches: `net.py`, the judge test (the review's probe).
- **L5: `net_pending()` drops a proposal under the allowlist's lock, and only the one it read.** A proposal merged
  meanwhile stays, with its ticks. Touches: `core.py`, the judge test (the review's forced interleaving).
- **L6: words.** "What holds is measured" is reworded; the design was read for other "holds" or "held" used as a
  verdict, and two more headings were reworded the same way (round 10's L2 and round 11's measured table).
  Touches: this design.

Made as written, with these differences found on the way:

- **Three import tests named a `--tick` line as typed**; they now check it is ticked and not typed.
- **The command's help** said `--tick` ticks "as if typed"; it says a line already waiting is ticked as it waits.
- **The allowlist tests' ports** (a fix made just before, for a CI failure) come from `TPD_TEST_PORT_BASE`, so
  Amendment 13 says which they are.

### Round 13 review (20 Dec 2026, of the candidate): the fixes, and what each touches

Written before each fix was made (four lows; no high, no medium, no way out):

- **L2 first: `--tick` prints each ticked line as its decision signs it.** A line already waiting is signed as it
  waits, so the command's `[x]` line shows the waiting settings, not the file's or the import's (the daemon's answer
  now names the settings it signs for each line); where they differ, a note says plainly "the waiting line's
  settings are signed: ...; the file's settings were not used". The decision's change lines show each field's value,
  now and after, not its name alone, for `add` and `remove` too. The function's docstring no longer says a tick is
  typing. Touches: the CLI (`_net_propose`, `_net_decision`), `core.py` (`net_change`'s answer), the import test (the
  review's probe, both cases).
- **L1: a filter kept without its start time is seeded too.** Round 10 made its filter without the hosts already
  listed and kept no start; such a state is now given a start at its first use with every host listed then put in
  the filter, as a new filter is. (Round 12's L3 note said the last dropped are put in too: only the hosts listed
  are, and the last dropped are answered "gone" before the filter is read.) Touches: `net.py` (`_seen_bits`), the
  judge test (the review's probe_filter.py, both cases).
- **L3: the allowlist's browser test takes a port that moves.** `e2e_allowlist.js` takes `TPD_E2E_PORT`, or
  `TPD_TEST_PORT_BASE` + 80 when that is set (not a gap: corrected to + 85 in round 14), or a random one from 17781 to
  18780 as `e2e.js` does; the README says so for both browser tests. Touches: the e2e, daemon/README.md.
- **L4: old promises marked replaced.** Round 10's L1 ("a host refused again and again stays listed"), round 11's
  "the owner's own typing marks a waiting line (`add`, or `--tick`)" and round 11's "so the time is always one from
  which the answer is true" each say which round replaced them. Touches: this design.

### Round 14 review (20 Dec 2026, of the candidate): the fixes, and what each touches

Written before each fix was made (six lows; no high, no medium, no way out). Each fix is kept small: this is the
last round before the allowlist is frozen for the release.

- **L1, L2: the command line prints only what is signed.** The `[x]` lines and the "adds N ticked lines" count come
  from the daemon's answer alone (`signs`, each line the decision adds, with its settings), matched to the file's
  lines by the daemon's own key (`canon_key`), not the command's. A ticked line already signed prints "already on
  the allowlist with {...}; not in this decision" (the daemon's answer now names them); one left out prints as left
  out; a second spelling of one host (HOST and HOST:443) prints "same host as ...", the spelling whose settings are
  signed keeping the `[x]`. None of these counts toward N. The note "the waiting line's settings are signed" shows
  only for a line that was waiting (the answer names those too). Touches: the CLI (`_net_propose`), `core.py`
  (`net_change`'s answer), the import test (the review's probe: signed already, HOST and HOST:443, an upper-case
  twin, settings as a list of pairs, settings as text).
- **L6: a line whose settings aren't an object is left out, the rest kept.** Settings given as text or as a list
  of pairs are refused for that line, with the reason, like any line that can't be signed; they never reach the
  waiting proposal. Touches: `core.py` (`net_change`), the judge test.
- **L3: a filter kept by earlier code starts again.** The state now marks a filter made by this code
  (`tried_seen_v`); a filter without the mark (written by rounds 10 to 13's code, with or without a start) is
  seeded with every host listed now and given a start now, as a new filter is. So no earlier state's start is
  taken on trust. Touches: `net.py` (`_seen_bits`), the judge test (the review's probe_r11_state.py).
- **L4: the browser test's offset is a real gap.** `TPD_TEST_PORT_BASE` + 80 and + 81 are `port(7860)` and
  `port(7861)`, which test_fix23b and test_fix24 take on the release branch. Every `port(...)` and `BASE + n` in
  daemon/tests was listed: 7864 to 7870 are free on both branches, so the browser test takes + 85 and + 86
  (`port(7865)`, `port(7866)`). The round 13 note and the README are corrected. Touches: the e2e, the README.
- **L5: `_tried`'s docstring** no longer says a host refused again and again stays. Touches: `net.py`.
- **The change lines name the host.** A decision that adds or removes a host prints "add host X with {...}" or
  "remove host X" (with the settings it had), not only the host's fields. Touches: `core.py` (`net_change`'s answer
  names the lines added and removed), the CLI (`_net_decision`), the import test.

Made as written, with these differences found on the way:

- **The filter is made before any line leaves the refused list** (a new host's eviction, a host signed, the owner's
  clear), not only at a tick's question: a state from earlier code whose first touch was a flood's eviction was
  otherwise seeded after its oldest line had gone, and that line was then said to have been off the list since.
- **The round 11 probe's state also drops the new mark** (`tried_seen_v`), since this code writes it and no earlier
  code did.
- **A line removed is named as signed** ("remove host ok.example:443" for a line signed that way), as the change
  lines name it.

### After the box run (21 Dec 2026) and round 15: the proxy's drain

The box run showed a `systemctl restart` of the proxy charging an open connection its whole lease (1 MB up, 16 MB
down) for about 1 KB and 5 KB. The proxy now drains on SIGTERM (the failure list below, PREREG Amendment 16): each
connection relaying is cut and its close told with what its meter measured, counted before the bytes are sent, so
never short; one still being set up is refused (`refused: egress-stopping`), by the drain itself, so the refusal is
sent before the command exits; the closes kept from earlier, then the proxy's own refusals still to send, are tried;
all within 2 seconds, and what isn't told by then is lost at exit and counted as for a kill (a refusal lost so leaves
no row). The broker's and the door's upgrade blocks stop the proxy before the daemon, so the drain finds the daemon
up.

Departures from the pass lines as first written: a stopped proxy's open connections end `cut: egress stopped`, with
measured counts, where they ended `cut: egress restarted`, with the whole lease, at its next start (AL12, Amendment
16).

## Why

The box install walls the agent's user off from everything but its model (through the door, 784) and the daemon's
agent port (782), and, with the broker, the broker (783). That keeps the record whole, but an agent that has real work
to do can't do it: a trading agent needs its chain's RPC, a launchpad's API, the X API, Telegram and a price feed. The
allowlist lets the agent reach the outside hosts its owner has signed for, and nothing else, with every connection on
the record.

It must not be a build for the owner. The owner doesn't write a list from nothing: `trigpoint-daemon allowlist
import` reads the agent's existing setup (its harness's config, its MCP servers, its permission rules), proposes a
list with where each host came from, and the owner signs it once. A new host later is one signed line.

The first user: a Hermes agent, its model (Claude) through the door, plus a chain's RPC over HTTPS, a launchpad's API,
the X API, Telegram's Bot API and a price feed.

## In one paragraph

The signed list is a `net` cap in the limits (`lock/caps.json`), signed like any limits change. A small egress proxy,
`trigpoint-egress`, runs as its own OS user (`trigpoint-egress`, never the agent's) on 127.0.0.1:788. The wall lets
the agent's user reach 788 and nothing new besides. The agent's harness and tools get `HTTPS_PROXY=http://127.0.0.1:788`.
For each connection the proxy asks the daemon (its own token, `egress.token`), which judges it against the signed list,
the limits and the pause; then the proxy checks the TLS SNI against the requested host, resolves the name itself,
refuses private, loopback and the box's own addresses, connects to the address it checked, and relays the bytes,
counting them against leases the daemon gives. Each connection is a row on the record when it ends: host, port,
address, start, end, bytes each way, and why it ended; each refusal is a row the first time and counted after. The
proxy never decrypts TLS: the record shows where the agent went and how much it sent and got, not what it sent.

## 1. The signed list

### Where it lives

In the signed caps, as a `net` cap beside `tools` and `standby`. The disc's LOCK-1 already leaves a cap's meaning to
the daemon ("an agent's tool list, a `tools` cap, ... are caps like any other: changed only by an approved `change`
row, their meaning outside the format"), so a `net` cap needs **no change to disc/SPEC.md**. It is changed by an
approved `change` of `caps`, so the agent can never change it, and every change is on the lock log with the key that
approved it.

Per agent, not per job, in v1: one daemon serves one agent, and the first user's agent is long-lived (a Telegram bot
and a trading loop, not runs a runner starts). A job's narrower list is section 8.

### Its shape

```json
"net": {
  "hosts": {
    "api.telegram.org": {},
    "rpc.chain.example": {"down_bytes_day": 2000000000},
    "launch.example": {"up_bytes_day": 1000000, "ask": 1},
    "api.x.example": {"up_bytes_day": 2000000, "conns_day": 2000},
    "node.chain.example:8545": {}
  },
  "limits": {"up_bytes_day": 100000000, "down_bytes_day": 4000000000, "conns_per_min": 300, "open_max": 64,
             "rows_per_min": 60}
}
```

- **`hosts`**: each key is one host and one port: `HOST` (port 443) or `HOST:PORT`. HOST is a DNS name in lower case,
  ASCII only (an international name in its `xn--` form), with no trailing dot, made of labels of letters, digits and
  `-`, with a last label that isn't all digits; or an IPv4 address in dotted form; or an IPv6 address in brackets
  (`[2001:db8::7]:443`). Every entry names one port. An address must be a public one: a private, loopback,
  link-local, shared, documentation-only, multicast or cloud metadata address can't be signed (the daemon refuses
  the caps change, and says which entry), nor can a name only a private network resolves (one ending in `.internal`,
  `.local`, `.localhost`, `.localdomain`, `.lan`, `.home.arpa`, `.intranet`, `.corp`, `.home`, `.private` or `.svc`).
  At most 256 entries.
- **No wildcards.** `*.example.com` can't be signed in v1. Shared domains (a cloud's storage, a pages host, a
  functions host) let anyone put a host under them, so a wildcard there opens the list to anyone's server, and the
  daemon can't tell a shared domain from an owner's own without the public suffix list, which it doesn't carry. The
  import lists every host it finds by name, and a wildcard it finds (a Claude Code `WebFetch(domain:*.x)` rule) is
  shown as one the owner must name hosts for.
- **Per-host limits**, each optional, each a whole number: `up_bytes_day` and `down_bytes_day` (bytes the agent sent
  to, and got from, this host:port in a day), `conns_day` (connections a day). "Requests" can't be counted in TLS
  without decrypting it, and one connection can carry many requests (keep-alive), so the limit is on connections and
  bytes.
- **`ask`**: `1` holds each new connection to this host until the owner allows it once, on the local page or with an
  approval signed elsewhere, as a tool's "ask every time" does (ten minutes, then refused). Off unless signed. It is
  per connection, not per request: a client that keeps its connection open asks once for all its requests on it.
- **TLS only.** Every entry is reached over TLS, through CONNECT (HTTPS, and WebSocket over TLS). Plain HTTP isn't
  carried in v1: an entry with an `http` field can't be signed (the daemon says why), and a request that isn't
  CONNECT is refused and is a row.
- **`limits`**: for all hosts together, each optional: `up_bytes_day` and `down_bytes_day`, `conns_per_min`,
  `open_max` (connections open at once), `rows_per_min` (connections that are a row each; past it, counted:
  section 4). The defaults while unsigned are 100 MB up, 4 GB down, 300, 64 and 60 a minute, marked "not signed yet"
  on every surface, as the daemon's other defaults are.

Whole numbers and plain strings only, as the disc's JSON needs (JCS-3). A day is the day the daemon's spend limits
count by.

A list the daemon can't read (signed in a shape it refuses) refuses every connection, and the daemon says so at
start, on the Today page and on the Limits page, as it does for an unreadable `tools` cap. No `net` cap means no host:
the box behaves as it does now.

**Warnings the Limits page and `status` show, on a list as signed** (the daemon never changes a signed list):

- an entry naming a model API's host (Anthropic's, OpenAI's, OpenRouter's, Google's, Bedrock's): a model reached
  there doesn't go through the door, so the door's spend limits and its record don't cover it.

### Signing

As any limits change: the Limits page ("Every limit (edit as JSON)"), one passkey signature; or a caps decision signed
with a key file and recorded with `trigpoint-daemon approval`. Two new commands make the decision, so the owner never
writes JSON by hand:

```text
trigpoint-daemon allowlist import [SOURCES...] --state STATE [--propose]   section 3
trigpoint-daemon allowlist add HOST[:PORT] [--up-bytes-day N] [--ask] --state STATE
trigpoint-daemon allowlist remove HOST[:PORT] --state STATE
trigpoint-daemon allowlist show --state STATE                               the list in force, with today's counts
trigpoint-daemon allowlist check HOST[:PORT] --state STATE                  what the proxy would do, and why
```

`add`, `remove` and `import --propose` each build the whole new caps (the caps in force with the `net` change made)
and open one caps decision: the page shows each line it adds or removes, and the owner signs once.

**Refused hosts become one signature, not a proposal.** (Since the owner's decision of 20 Dec they are a section of
the Limits page, unticked, above: "The refused hosts on the page".) A host the proxy refuses as unlisted is gathered (50 hosts at
most). The daemon writes no growth proposal for them: the local page shows them under Needs you as **one item**, "The
agent tried hosts that aren't on its list", however many refusals there were: each host once, with how many times and
when last, so a burst of refusals is one item with counts, never a flood. One button opens the caps decision that adds
the hosts the owner ticks. One signature. The item never pushes the owner's phone, and isn't sent to it: it is seen on
the local page, and counted in the day's digest. This departs from the tool list's way (D17: a run's refused calls make one growth
proposal, accepted and then put in, two signatures), so that a new host is one signed line; the refused rows are
already on the record, so nothing is lost by writing no proposal row.

## 2. Enforcement

### The parts

```text
agent's user ──HTTPS_PROXY──> 127.0.0.1:788 trigpoint-egress (user trigpoint-egress)
                                   │   ask, lease, settle (egress.token, HMAC as the door's)
                                   ├──> 127.0.0.1:781 the daemon: judges, counts, writes the rows
                                   │   DNS
                                   ├──> the resolver's stub (127.0.0.53)
                                   │   TCP to the address it checked
                                   └──> a public address, on the signed port
```

- **`trigpoint-egress`**, from the daemon's checkout (`daemon/bin/trigpoint-egress`, the `trigpoint_daemon.egress`
  module), Python standard library only, as the door is. It runs as its own system user, `trigpoint-egress`, with
  only `CAP_NET_BIND_SERVICE` (788 is under 1024, so the agent's user can't take the port while the proxy is down).
  It holds no key and no login: its only secret is its copy of `egress.token`.
- **The daemon** judges. It holds the signed list, the day's counters, the pause, the asks and the record. The proxy
  asks it about every connection before a byte goes out, and if the daemon can't be reached, nothing goes out.
- **The wall**: the agent's user may reach 782, 784 and now 788 on the loopback, and nothing else. The proxy's user
  may reach the resolver's stub, the daemon's page port (its route only, as the door's), and public addresses; never
  the loopback otherwise, the box's private networks, or the cloud's metadata address (section 5 has the rows).

The proxy, not the daemon's own process, does the connecting: the daemon holds the log key, and the code that parses
what the agent sends and talks to the outside stays out of that process.

### One connection, step by step

The agent's client sends `CONNECT host:port HTTP/1.1` (HTTPS, and WebSocket over TLS). Any other request (a plain
HTTP request in absolute form, `GET http://host/path HTTP/1.1`) is refused at once (`plain-http`), with a row naming
the host it named, and nothing goes out.

1. **Who is calling.** The proxy serves the agent's user only. On a box, the wall marks the agent's packets to 788
   (`meta mark set 0x788`, as it marks each broker server's packets to its forwarder) and the proxy reads the accepted
   socket's mark (`net.ipv4.tcp_fwmark_accept = 1`, which the broker's install already sets; the door-only install
   sets it too). In tests, it reads the caller's uid from `/proc/net/tcp`. Any other caller is closed with nothing
   read, and is a refused row (`not-the-agent`) the first time, counted after.
2. **The request line and headers**, within 10 seconds and 16 KB, or it is closed (`slow`, `too-long`). One request
   line, one Host header; no userinfo (`user@host`); a `Proxy-Authorization` header is dropped, never forwarded.
3. **The host, normalised and checked for form**, before anything is asked or resolved: lower case, a trailing dot
   dropped, ASCII only. A name that Python's or the C library's address parsers would read as an IPv4 address in any
   spelling (`2130706433`, `0x7f.1`, `127.1`), or whose last label is all digits, is an address, not a name. A port
   outside 1 to 65535 is refused. Anything malformed is refused here (`bad-host`).
4. **The daemon is asked** (`POST /api/egress/open`: a fresh connection id, the host, the port, and `tls`, the one kind v1 carries). It
   answers:
   - `allowed`, with a lease: the bytes each way and the seconds the proxy may use before it asks again (by default
     the smaller of what is left today and 1 MB up, 16 MB down, 30 seconds);
   - `ask`: the proxy waits on the ask (up to ten minutes; the client's own timeout may end it first), then has
     `allowed` or `refused`;
   - `refused`, with a reason and the line the agent is told: `not-listed`, `port`, `paused`, `over` (a limit, named),
     `open-max`, `rate`, `list-unreadable`.
   The daemon answers before any DNS lookup, so **a name that isn't signed is never resolved**: an agent can't push
   data out through DNS queries for names the proxy looks up for it.
5. **TLS (CONNECT).** The proxy answers `200 Connection established` and reads the client's first TLS record, the
   ClientHello (within 10 seconds, 16 KB at most, across as many TCP segments and records as it comes in). It must
   carry exactly one SNI host name, and that name, normalised as in step 3, must equal the CONNECT host. Not TLS
   (`not-tls`), no SNI (`no-sni`), or another name (`sni-mismatch`): the connection is closed and nothing has gone
   out. An entry that is an IP address takes a ClientHello with no SNI, or one whose SNI is that address. A
   ClientHello carrying `encrypted_client_hello` (0xfe0d) or the older ESNI (0xffce) is refused too (`ech`: the name
   the server routes by is hidden; round 4 review). The ClientHello bytes are kept and sent upstream unchanged.
6. **Plain HTTP** isn't carried in v1 (step 2's request must be CONNECT). Once the TLS handshake starts, the stream
   to the signed host and port carries whatever the agent sends: the proxy checks the ClientHello and no more.
7. **DNS.** The proxy resolves the name itself (`getaddrinfo`, through the box's resolver stub), A and AAAA. The agent
   needs no DNS of its own, and the wall still gives it none.
8. **The addresses.** Every address the name resolved to must be public. If any is not, the connection is refused
   (`private-address`, with the address on the row), even when others are public: a name that answers with a private
   address is not one to trust with the rest. Refused, for IPv4: 0/8, 10/8, 100.64/10, 127/8, 169.254/16 (the cloud's
   metadata address among them), 172.16/12, 192.0.0/24, 192.0.2/24, 192.168/16, 198.18/15, 198.51.100/24,
   203.0.113/24, 224/4, 240/4, and the metadata addresses outside those (Azure's 168.63.129.16); for IPv6: `::/96`
   (the unspecified address, `::1`, and the old IPv4-compatible form), `::ffff:0:0:0/96` (IPv4-translated), `fc00::/7`, `fe80::/10`, `ff00::/8`, `2001:db8::/32`, and
   an IPv4 address carried inside an IPv6 one (`::ffff:0:0/96`, NAT64's `64:ff9b::/96`, 6to4's `2002::/16`, Teredo's
   `2001::/32`, the local NAT64 `64:ff9b:1::/48`), refused outright (as built since the round 6 review; before, judged
   as that IPv4 address; a network's own NAT64 prefix can't be listed), and the walls drop them for the proxy's user
   too, with `192.88.99.0/24`, `fec0::/10`, all of `2001::/23` and `3fff::/20` (round 7 review, N2), and `5f00::/16`
   and `100:0:0:1::/64` (round 8, L7); the name is
   looked up as an absolute name, so the box's search domains never apply (round 7, N3); and every address of the box itself (read from the kernel's
   tables at each start and every minute), so a service listening on the box's public address can't be reached
   through it. An entry that is an address skips DNS and is checked the same way.
9. **Connect to the address checked**, never the name again: a second lookup could answer differently (DNS
   rebinding). The first public address that connects is used, within 10 seconds. The address is on the row.
10. **Relay**, counting bytes each way against the lease. Before a lease runs out (its bytes or its seconds) the proxy
    asks for another (`POST /api/egress/more`, with what was used). Refused (paused meanwhile, a limit reached, the
    list changed and no longer names the host, the daemon unreachable): the connection is cut. A connection with no
    bytes either way for 15 minutes is closed (`idle`).
11. **Close** (`POST /api/egress/close`): the bytes each way, the end, and why it ended. The daemon writes the row.

Refusals the proxy makes on its own (steps 1 to 3, 5 to 9) are reported to the daemon in batches, a kind and the
host, at most 64 a batch (`POST /api/egress/refused`), as the door reports its refusals. While the daemon can't be
reached the proxy keeps up to 256 distinct refusals to tell it, and counts the rest as lost.

### What the record shows, and what it doesn't

The proxy doesn't decrypt TLS in v1. So the record shows **where** the agent went (host, port, address), **when**,
and **how much** it sent and got (bytes of the TLS stream, its handshake included), and **not what** it sent or got:
not the path, not the request, not the answer. A post of a secret to a signed API looks, on the record, like any
other post of that size to that host.

### WebSocket, long polls and webhooks

- **WebSocket over TLS** (`wss://`) is a CONNECT like any other: it works, and its bytes are counted.
- **WebSocket over plain HTTP** (`ws://`) isn't carried in v1.
- **Long polling** (Telegram's `getUpdates` holds a request open for up to its timeout) is a quiet connection; the
  idle limit is 15 minutes, well over any long poll. A connection open longer than an hour is a row for each hour it
  stays open (section 4), so a long-lived connection is on the record within the hour.
- **Webhooks** need inbound connections: the wall refuses every connection from another machine to the agent, and the
  allowlist doesn't change that. A Telegram bot on this box uses long polling (Hermes's default when no webhook URL
  is set).

### Other protocols

- **An RPC node over HTTPS or WSS**: a CONNECT, as above. This is how the chain's RPC is reached.
- **TLS on another port** (`node.chain.example:8545` with TLS): a signed entry with that port.
- **Raw TCP** (no TLS: a chain node's own peer protocol, a database's wire protocol): **refused in v1.** A CONNECT
  whose first bytes aren't a TLS ClientHello is closed (`not-tls`). Opening raw TCP means trusting a stream the proxy
  can't name a host in: an owner who needs it is a decision for after v1 (section 8), likely an entry flag (`raw: 1`)
  checked only by address and port, and marked so on the Limits page.
- **UDP** (QUIC, HTTP/3, DNS of its own): none. The wall drops it; HTTP clients fall back to TCP.
- **SOCKS**: not offered. Some clients (Claude Code among them) don't support it, and one proxy form is enough.

### Clients that ignore the proxy

A program that ignores `HTTPS_PROXY` connects directly, and the wall drops it: it fails, nothing leaves, and nothing is
on the record (the wall's counter is). Known cases: Python's `aiohttp` reads the proxy variables only with
`trust_env=True`; Node's own `fetch` only with `NODE_USE_ENV_PROXY=1` (set by the install, below); curl reads the
lower-case `https_proxy`, and `HTTP_PROXY` only in its lower-case form, so the install sets both cases; Hermes's
`TELEGRAM_PROXY` and `DISCORD_PROXY`, where set, replace `HTTPS_PROXY` for those connections (the import says so if
they are set to anything else). Claude Code reads the proxy variables, and its WebFetch tool asks
`api.anthropic.com` about each domain first unless `skipWebFetchPreflight` is set: `harness-settings` sets it when a
`net` cap is in force, so the model's API host need not be signed (section 4). A transparent proxy for such programs is
left out of v1 (section 8).

## 3. Import, so the owner doesn't build the list

```text
trigpoint-daemon allowlist import [--hermes DIR] [--claude-code DIR] [--mcp FILE] [--scan DIR] [--hosts FILE]
                                  [--from-record] [--state STATE] [--propose] [--tick HOST] [--json OUT]
```

It reads, it proposes, and it changes nothing. It prints a table, one line a host:port, with where it came from, and
what it would do with it:

```text
host:port                     sources                                            proposed
api.telegram.org:443          ~/.hermes/.env: TELEGRAM_BOT_TOKEN (Telegram)       add
rpc.chain.example:443         ~/.hermes/config.yaml:31 (mcp_servers.chain.url)    add
launch.example:443            ./bot/launch.py:12 (a URL in the code)              add
api.anthropic.com:443         ~/.hermes/config.yaml:4 (model.base_url)            left out: the model, through the door
*.cdn.example                 .claude/settings.json: WebFetch(domain:*.cdn...)    left out: a wildcard; name its hosts
localhost:9000                .mcp.json (mcpServers.local.url)                    left out: this machine
(stdio) chain-tools           .mcp.json (mcpServers.chain-tools.command)          its hosts aren't in its config
```

With `--propose` it sends the proposed list to the running daemon (the owner's own command line, `cli.token`), which
keeps every line for the page, and opens one caps decision only for lines ticked with `--tick HOST`: the caps in
force, with `net.hosts` gaining those lines (and keeping the hosts already signed). An import's lines are suggestions to
read and tick: none starts ticked, from any source (round 3 review). The page shows each line, its source and its tick,
with a "Tick all from FILE" button for each file; the owner ticks what it wants and signs once. Only a host the owner
types (`allowlist add`, the field on Limits), or ticks with `--tick`, starts ticked. Without `--propose` it only prints
(`--json` writes the proposed `net` block to a file, for signing with a key file elsewhere).

What it reads:

- **Hermes**: `config.yaml` in the folder given (its own default is `~/.hermes`): every value that is wholly a URL
  (`model.base_url`, `custom_providers[].base_url`, `auxiliary.*.base_url`, `mcp_servers.*.url`, and any other), by
  key path, found by a line reader of the YAML subset Hermes writes (the standard library has no YAML parser: a line
  whose value isn't a plain scalar is shown as "not read"). `.env` beside it: the values of names ending `_URL`,
  `_BASE_URL`, `_HOST`, `_ENDPOINT` or `_API_BASE`, when wholly a URL or a host (no other value is read); and **the
  names alone** (never their
  values) of a small table of services the import knows, each with its hosts and the documentation it took them from
  (`TELEGRAM_BOT_TOKEN`: Telegram's Bot API, `api.telegram.org`). `TELEGRAM_PROXY` and `DISCORD_PROXY`, if set, are
  named as replacing the proxy.
- **MCP servers**: Claude Code's (`.mcp.json` in the folder, `~/.claude.json`'s `mcpServers`, the managed MCP file)
  and Hermes's (`mcp_servers`): an HTTP server's `url` gives its host. A stdio server (`command`) names no host: the
  table says so, and that its hosts come from refusals (`--from-record`), or from putting it behind the broker.
- **Claude Code's permission rules**: `WebFetch(domain:HOST)` in `permissions.allow` and `sandbox.network.allowedDomains`
  in each settings file (`~/.claude/settings.json`, the folder's `.claude/settings.json` and `settings.local.json`,
  the managed settings). A `*.` wildcard is listed as one to name hosts for.
- **The OpenAI Agents SDK, LangGraph and Strands**: their hosts are in code, not a config. `--scan DIR` reads the text
  files under DIR (`.py`, `.ts`, `.js`, `.json`, `.toml`, `.yaml`, `.yml`, `.env*`, 1 MB each, 10,000 files at most,
  no link followed out of DIR) for URL literals (`http`, `https`, `ws`, `wss`) and for `.env`-style lines as above;
  LangGraph's `langgraph.json` names its `.env` file, which is read too. Each find is marked "a URL in the code:
  check it".
- **A plain list**: `--hosts FILE`, one `HOST` or `HOST:PORT` a line.
- **The record**: `--from-record`, the hosts refused as unlisted that the record holds (it takes no time: as built),
  each with how many times and when last. Never a host the agent named only as a private, loopback or
  link-local address, or a name refused for resolving to one, or this machine's names (`localhost`): those can't be
  signed, and are listed as left out.

Its own rules:

- It prints hosts and ports only: never a URL's path, query or user part (they can carry a key), never a value of a
  name it reads for its name alone, never anything that isn't a parsed host (a URL whose authority doesn't parse
  cleanly, a value or a line that isn't a host, a wildcard whose rest isn't a host, a rule's text, a server's name, a
  key path), shown instead by its file and line and a fixed label.
- It reads files the agent may have written (the agent's own config, its code). So everything it shows carries its
  source, every line starts unticked, and nothing goes on the list until the owner ticks it and signs. (Round 2 marked
  lines by who could have written their files; round 3 found that guess racy and wrong on a Mac's shared folder, so
  no line is trusted by its source.)
- It runs as root on the box or as the owner on their own machine (the Mac's `trigpoint-vm allowlist import`, section
  5), reads with Python `-I`, bounded sizes, and runs nothing it reads.
- Left out, with the reason shown: the model's API (it goes through the door: `ANTHROPIC_BASE_URL` and the like should
  point at the door, and the import says so), loopback and private addresses, the box's own services, wildcards.

### Finding the hosts an agent uses, without learn mode

An agent whose hosts aren't in any config (a tool that builds its URLs, a stdio MCP server) finds them by running:

1. Run it once with the list empty, or with what the import found. Every host it tries that isn't signed is refused
   before anything is sent and before its name is looked up: a row with the host and port only.
2. `allowlist import --from-record` lists those hosts with their counts, beside whatever else it read; `--propose`
   opens one caps decision for the owner to sign.
3. Run again. A host the agent reaches only after a host now signed answers shows up the same way, one run later.

Nothing the agent sends to an unsigned host ever leaves the box, so finding the hosts costs runs, not exposure. A learn
mode that let connections to unsigned hosts through for a window was designed and is left out of v1 (section 8):
letting data out to hosts the agent picks is what the allowlist exists to stop.

## 4. Threats

**Data leaving through an allowed host.** The allowlist can't stop exfiltration to a host that is itself allowed. An
agent told to (by an injected instruction, say) can post a secret it holds to a signed API: a tweet through the X API,
a message through Telegram, a field in a launchpad request. The proxy sees bytes, not content. What helps:

- per-host `up_bytes_day`, sized to the work (a bot posting short messages needs little): it bounds how much, not
  whether;
- the record: every connection's host, time and bytes, so an unusual post is visible after, and a large one is cut by
  its limit;
- keeping secrets that matter out of the agent. A secret the agent holds can leave in 64 bytes, under any byte
  limit. A wallet's signing key, above all, belongs outside the agent's user, as the broker keeps GitHub's and Slack's
  logins outside it; logins added on the way out for plain HTTPS APIs (the broker's forwarder, made general) are
  the next step (section 8), not v1.

**The door's key through the proxy.** The model's key is in `/var/lib/trigpoint-door/anthropic.key`, 0600 the door's
user's, and in the door's memory (no core files). The agent's user can't read either, the proxy's user can't either,
and the door never sends the key to the agent: the agent holds a pass that works only at the door. The proxy refuses
the loopback and the box's own addresses (step 8, and the wall's rows for its user), so the door itself (784) can't be
reached through the proxy either; it needn't be, since the agent reaches it directly.

**The door's upstream with a stolen key.** The key can't be stolen by the agent's user (above). Even so, the model's
API host is on the list only if the owner signs it: the import leaves it out and the Limits page warns of any model
API host signed (section 1). Without it on the list, a key that came from anywhere else still can't reach a model.

**DNS tricks.** An unlisted name is never resolved (step 4). A signed name that resolves to a private, loopback,
metadata or the box's own address is refused (step 8), whether by its own record, a CNAME or `/etc/hosts`. DNS
rebinding (a public answer, then a private one): the proxy resolves once and connects to the address it checked
(step 9). A name in an address's spelling (`127.1`, `2130706433`) is treated as an address (step 3).

**SNI and Host mismatch.** On TLS, the SNI must equal the CONNECT host (step 5), so a client can't name a signed host to
the proxy and another to the server. What the proxy can't see: the HTTP Host inside the TLS stream. A server that
serves many names on one address (a CDN) may route a request by that inner Host to a site the owner never signed
("domain fronting"). Many CDNs refuse a Host that differs from the SNI; some don't. This is a limit of v1 (no
decryption), said in KNOWN_LIMITS.

**IPv6.** Treated as IPv4 is: public addresses only, an IPv4 address inside an IPv6 one judged as IPv4 (step 8). The
proxy listens on 127.0.0.1 only; the wall gives the agent no IPv6 route but `::1` where the broker's install already
does.

**Redirects.** The proxy never follows one: it relays bytes. The client follows a redirect itself, with a new
CONNECT, which is checked like any other: a redirect to an unlisted host is refused.

**Ports.** Only the port an entry signs (443 by default). The wall lets the proxy's user reach any port of a public
address; the proxy checks the port against the list before it connects.

**The agent flooding the record.** Bounded as the daemon's other rows are (D5):

- a refusal is a row the first time for each distinct host, port and reason in a run (or, with no run open, a day);
  the same again is counted, the count written on the run's row or as a `refused-count` row later. Distinct refusals
  past 50 a run are counted, not rows. A million random names make at most 50 rows and a count;
- allowed connections: up to `rows_per_min` (60 by default) are a row each; past it, connections to each host:port in
  that minute are one `net-count` row (how many, bytes each way, first and last start). Every connection is on the
  record, alone or in a count;
- `conns_per_min` (300) and `open_max` (64) refuse past them, counted as above;
- the proxy closes a connection that doesn't send its request in 10 seconds, and holds at most 256 connections at
  once, all told (the daemon's `open_max` refuses past its own count well before), the oldest one still sending its
  request closed for a new one past 16 of those, as the broker does.

**The proxy's own failures fail closed.**

- The proxy down: nothing listens on 788, the agent's connections are refused by the kernel, and no other user can
  take 788 (under 1024).
- The daemon unreachable, or its answer not MACed with `egress.token` (the door's way): every new connection is
  refused; an open one is cut when its lease runs out (30 seconds at most).
- DNS failing: refused (`dns`).
- The proxy killed with connections open: they drop. At its next start it tells the daemon (`POST /api/egress/hello`
  with a fresh start id), and the daemon closes every connection of an earlier start with a row (`cut: egress
  restarted`), counting the whole of each lease given as used.
- The proxy stopped or restarted (SIGTERM, as `systemctl stop` and `restart` send; added after the box run of 21 Dec
  2026, PREREG Amendment 16): it stops listening, refuses a connection still being set up (`refused:
  egress-stopping`), cuts each one relaying, and tells the daemon each one's close with what its meter measured (bytes
  are counted before they are sent, so never less than moved), its row ending `cut: egress stopped`, then the closes it
  kept from earlier and the refusals it was still to send, all within 2 seconds. It exits straight after: a close not told by then is lost, and the
  connection is counted as above, its whole lease, at the next start or by the lease's backstop.
- A list the daemon can't read: every connection refused (section 1).
- The wall not loaded, or not the wall as written: the proxy's unit doesn't start (`agent-wall-check`, as the door's
  and the daemon's units check it), nor do the others.
- A fault in one connection's handling: that connection is closed, a row (`error`, the exception's type only).
- The proxy taken over: it can reach what its user's wall rows let it (public addresses, DNS, the daemon's route), and
  holds `egress.token`, which can ask, lease and settle and do nothing else; it can't write the record, read the
  log key or reach the box's services.

## 5. What changes in the box install and the Mac VM

One command stays one command: on a Mac, `trigpoint-vm up`; on a box, the door's README's blocks as now, with one
more. The list starts empty, so a box installed with the proxy and no `net` cap reaches what it reaches now.

### The box without the broker (the door's README)

1. **Step 1**: one more user, `useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin trigpoint-egress`.
2. **Step 3, the wall** (`door/deploy/agent-wall.nft`): the agent's accept names `{ 782, 784, 788 }` and marks its
   packets to 788 (`meta mark set 0x788`); new rows for `trigpoint-egress`: the resolver's stub (UDP and TCP 53 on
   127.0.0.53), the daemon's page port (127.0.0.1:781), every other loopback address refused, the private, shared,
   link-local, metadata and multicast ranges refused (IPv4 and IPv6, as the broker's rows for squid), and `fib daddr
   type local` refused where the kernel takes it in the output hook (the build checks; the proxy refuses the box's own
   addresses either way); then accept. `agent-wall-check` checks the new rules exactly, as it checks the old.
   `net.ipv4.tcp_fwmark_accept = 1` in `/etc/sysctl.d/`.
3. **Step 3b, new: the egress proxy**, as root, after the daemon's first start:

   ```sh
   install -d -m 0755 /etc/trigpoint-egress
   install -m 0400 -o trigpoint-egress -g trigpoint-egress /srv/trigpoint-daemon/state/egress.token /etc/trigpoint-egress/daemon.token
   install -m 0644 /opt/trigpoint-daemon/deploy/trigpoint-egress.service /etc/systemd/system/
   install -m 0644 /opt/trigpoint-daemon/deploy/egress.environment /etc/trigpoint/agent/egress.env
   systemctl daemon-reload; systemctl enable trigpoint-egress; systemctl restart trigpoint-egress
   ```

   `trigpoint-egress.service`: the proxy's user, `CAP_NET_BIND_SERVICE` only, `Requires=` and `After=` the wall's
   unit, `ExecStartPre=+... agent-wall-check`, `LimitCORE=0`, `NoNewPrivileges`, `ProtectSystem=strict`, no writable
   folder (it keeps nothing on disk: the daemon keeps the counts), its own `/tmp` and IPC. `egress.env` (no secret,
   root's 0644): `HTTPS_PROXY`, `HTTP_PROXY`, `https_proxy`, `http_proxy` all `http://127.0.0.1:788`, `NO_PROXY` and
   `no_proxy` `127.0.0.1,localhost,::1` (the door, the daemon and the broker stay direct), `NODE_USE_ENV_PROXY=1`.
4. **Step 5, the harness**: the run line reads `egress.env` beside `door.env`; `harness-settings` adds
   `skipWebFetchPreflight` and a `WebFetch(domain:HOST)` allow rule for each signed host, so Claude Code's WebFetch
   reaches them without asking.
5. **Check it's working**: `systemctl is-active trigpoint-egress`; `ss -ltnp 'sport = :788'`; as the agent's user,
   `curl -s -x http://127.0.0.1:788 https://not-signed.example/` is answered by the proxy's refusal line, and is a
   refused row.
6. **The door's pin.** The wall's files are in `door/`, so the door's tree id changes and
   `daemon/deploy/trigpoint-door.pin.json` must be made again. The pin is being fixed on its own (it is made from the
   release's `door/` tree, with a repin tool and a check); this build doesn't touch it, and re-pins with that tool
   after its wall changes, once that fix is in.

### The box with the broker (broker/DEPLOY.md, daemon/DEPLOY.md)

The same user, unit, token copy and `egress.env`; `broker/deploy/wall.nft` gets the same rows (the agent's `{ 782,
783, 784, 788 }`, the proxy's user's rows). The proxy's unit runs `trigpoint-wall-check egress` before it starts
(`trigpoint_broker/wall.py`): the live table is the wall file's, as `table` checks, and its out chain has these rows
exactly, so an old or edited wall file without them stops the proxy (round 3 review, L3; as built, before that the
unit ran `table` alone, which compared the live table with whatever the file held). `agent.service` gains
`EnvironmentFile=-/etc/trigpoint/agent/egress.env`. The broker's squid (785) is
unchanged: it serves the broker's forwarders only. The port list in each document gains 788.

### The Mac VM (`mac/`)

1. `mac/vm/make_steps.py` and `steps.json` take the door's README's new blocks (step 3b); `readme-steps.sh` and
   `owner-steps.sh` are made again from them (the drift test checks they match).
2. `mac/vm/provision.sh`: a new step, `egress`, after the door (or after the broker's wall), with its check: the unit
   active, 127.0.0.1:788 listening, the wall as written, and an unsigned host refused from the agent's user.
3. `mac/vm/vm-checks.sh`: new checks `egress-port` (the agent reaches 788 and still nothing else), `egress-refuses`
   (an unsigned host, and 127.0.0.1:784 through the proxy, both refused), `egress-dns` (the agent still has no DNS).
4. `mac/trigpoint-vm`: `allowlist import|add|show` run on the Mac. `import` runs the release's importer with the Mac's
   Python (3.11 or later, which the owner's disc tools need already) against the Mac's own folders (an existing Hermes
   in `~/.hermes`, a project), so an agent being moved into the VM brings its list with it, and only hosts and their
   sources cross into the VM, never a key; it then opens the caps decision in the VM's daemon for the owner to sign on
   the page. `up --allowlist-from DIR` does the same at the end of `up`, so the owner's first visit to the page (which
   they make anyway, to set up the passkey) signs the list too.
5. `trigpoint-vm shell` reads `egress.env`.

## 6. What changes in the docs

- **daemon/DAEMON_SPEC_V01.md**: a new decision, D24, the allowlist: the `net` cap, the proxy and its route, the rows,
  refused hosts gathered into one item for one signature.
- **daemon/README.md**: a section "The allowlist" (the cap, the commands, the proxy, the rows); the `allowlist`
  commands in the command list; the tests and their ports; its known limits; the "tool list governs tools that need
  no network" limit rewritten (below).
- **door/README.md**: the users and ports (788), step 1, step 3's wall, step 3b, step 5's run line, "Check it's
  working", "Its limits" ("Only calls through the door" now says the wall gives the agent its model and the hosts
  signed for it), and the closing paragraph on MCP servers: an MCP server run as the agent's user can reach its
  service through the allowlist, with its login readable by the agent; the broker is still the way to keep a login
  out of the agent.
- **daemon/DEPLOY.md and broker/DEPLOY.md**: the proxy on the broker's box; the wall's rows; the port lists;
  `agent.service`'s environment.
- **KNOWN_LIMITS.md**: a new section, "The allowlist": no TLS decryption (where, when and how much, not what); data
  can leave through a signed host, and a secret the agent holds can leave under any byte limit; domain fronting
  through a signed host's CDN; clients that ignore the proxy fail; no wildcards; no raw TCP, UDP or inbound
  connections; bytes counted are TLS bytes, handshakes included; a refusal by the wall (a client that ignored the proxy) is no row. And the existing items changed: "On the
  box without the broker, the tool list governs tools that need no network" (it now reaches signed hosts), "Model
  spend is limited only where the door is installed" (an owner who signs a model API host goes round the door).
  "The agent's name lookups leave the box without the broker" stays: systemd-resolved still looks up a name the
  agent asks the system's resolver for; the allowlist doesn't close that.
- **README.md** ("On a Mac"): `trigpoint-vm allowlist import` and `up --allowlist-from`.
- **broker/docs/harnesses/hermes.md**: the proxy variables, `TELEGRAM_PROXY`, long polling rather than webhooks.

## 7. Pass lines

Scripted, with no real network: fake hosts on 127.0.0.1, ports 21600 to 21699 (a TLS server with a test certificate
made by `openssl` at test time into the scratch folder, never committed; a plain HTTP server; a WebSocket echo; a
server that redirects). The proxy under test takes a resolver and an address policy as constructor arguments that
only the tests pass (never a command-line option or a config key), so the shipped command can't be told that
127.0.0.1 is public. Each line is pre-registered (a `PREREG_ALLOWLIST.md` with its sha256, as the broker's) before
the code is written.

- **AL1 Allowed.** A signed host resolved (by the test resolver) to a fake TLS host: the client's request gets the
  fake's answer through the proxy; one `net` row with host, port, address, start, end, bytes each way (both above
  zero), `closed`.
- **AL2 Unlisted.** An unsigned host: the proxy answers its refusal line, the test resolver was never asked, the fake
  host saw no connection; one `net-refused` row, `not-listed`; the host listed under Needs you.
- **AL3 SNI.** CONNECT to a signed host with a ClientHello naming another: closed, no upstream connection,
  `sni-mismatch`. No SNI: `no-sni`. Not TLS: `not-tls`.
- **AL4 Ports.** A signed `host` (443) asked on 8443: refused, `port`. A signed `host:8443` on 8443: allowed.
- **AL5 Addresses.** Under the real address policy, a signed name resolving to each of 127.0.0.1, 10.0.0.1,
  169.254.169.254, an address in 100.64/10, 0.0.0.0, ::1, fe80::1, ::ffff:127.0.0.1, 64:ff9b::7f00:1, 2002:7f00:1:: and the box's
  own address is refused, `private-address`, with no connection attempted; a name answering one public and one
  private address is refused. `127.1`, `2130706433` and `0x7f.1` as hosts are addresses, refused as unsigned.
- **AL6 Rebinding.** A resolver that answers a public address the first time and 127.0.0.1 after: the proxy asks it
  once and connects to the first answer.
- **AL7 Plain HTTP** (as amended, PREREG Amendment 1). Any request that isn't CONNECT (an absolute-form GET, a
  POST, a request with `Upgrade: websocket`) is refused, `plain-http`, with a row, even to a host on the list, and
  the fake host gets no request.
- **AL8 WebSocket** (as amended). `wss` through CONNECT to a fake WebSocket echo over TLS: frames go both ways,
  bytes counted, one row. `ws` is refused as AL7 says.
- **AL9 Byte limits.** `up_bytes_day` 10,000: a client sending 20,000 is cut at no more than 10,000 and one read
  buffer; its row says `cut: up_bytes_day`; the next connection is refused `over` until the test clock's next day.
  The same for `down_bytes_day`, `conns_day`, and the `limits` block's.
- **AL10 Ask.** An `ask` entry: the CONNECT waits; allowed once with an approval, the tunnel opens; declined, refused;
  no answer in the test's shortened wait, refused. Each is a row.
- **AL11 Fail closed.** The daemon stopped: a new connection is refused, `daemon`, nothing sent upstream; an open one
  is cut at its lease. The daemon back: the refusal reaches the record. The proxy stopped: the agent's connection to
  788 is refused by the kernel.
- **AL12 Restart.** The proxy killed with a connection open, then started: the daemon closes that connection with a
  row, `cut: egress restarted`, its whole lease counted.
- **AL13 Flood.** 5,000 unsigned names: at most 50 `net-refused` rows, and a count with the rest. 2,000 allowed
  connections in a test minute with `rows_per_min` 60: 60 `net` rows, and `net-count` rows whose sums with them equal
  the 2,000 and their bytes. `conns_per_min` and `open_max` refuse past them, counted.
- **AL14 The door.** CONNECT 127.0.0.1:784, and a signed name resolving to 127.0.0.1 on 784: refused. A list signing
  `api.anthropic.com` shows the model-API warning on the Limits page and in `status`.
- **AL15 Who.** A connection to the proxy from a test user that isn't the agent's (as root; skipped, saying so,
  otherwise): closed with nothing read, a row `not-the-agent` the first time, counted after.
- **AL16 Pause.** Paused: a new connection refused, `paused`; an open one cut within its lease; lifted, connections go
  through again.
- **AL17 The list's form.** The daemon refuses to sign, with the entry named: a wildcard, an upper-case or non-ASCII
  name, a name with an all-digit last label, a private or loopback address, port 0 or 70000, an entry with
  `http` (plain HTTP isn't carried in v1), a `learn` block (not in v1), more than 256 entries. A list in force that the
  daemon can't read refuses every connection.
- **AL18 Import.** Fixtures of a Hermes `config.yaml` and `.env`, Claude Code's settings, `.mcp.json` and
  `~/.claude.json`, a `langgraph.json` with its `.env`, and code with URL literals give exactly the expected table:
  each host with its sources, the model's API, loopback, wildcards and stdio servers left out with their reasons.
  Canary strings in the fixtures' secret values, URL paths, queries and user parts never appear in its output or its
  JSON. `--propose` opens one caps decision whose new `net.hosts` is the old one plus the `add` lines.
- **AL19 From the record.** After a run against an empty list that tried three unsigned hosts (one of them 40
  times), `allowlist import --from-record` lists exactly those three, each with its count and when last, and
  `--propose` opens one caps decision adding them; the refused rows hold the host and port, and the fake hosts saw no
  byte. The page shows them as one item with three hosts and their counts, and no push was sent.
- **AL20 Redirects.** A fake host answering 302 to an unlisted host: the client's next CONNECT is refused.
- **AL21 Malformed.** A request line past 16 KB, headers not done in 10 seconds (test clock), a ClientHello past 16
  KB, a CONNECT with userinfo or two Host headers: each closed with nothing sent upstream, and a row.
- **AL22 DNS.** A resolver that fails: refused, `dns`, a row.
- **AL23 The wall.** `agent-wall-check` passes the new wall and fails the old one, one with 788 missing, one with
  the proxy's user's rows missing or reordered (as text, always; with nft as root, where it can run).
- **AL24 Real clients.** Through the proxy to the fake hosts, each skipped where it isn't installed: curl, Python's
  `urllib`, `requests` and `httpx`, Node's `fetch` with `NODE_USE_ENV_PROXY=1`, and Claude Code with `egress.env`
  set: its model calls still go straight to a scripted door (`NO_PROXY`), and its WebFetch of a signed fake host goes
  through the proxy.
- **AL25 The record checks out.** After AL1 to AL22 and AL26 to AL28, the place passes `trigpoint-verify` against
  the owner key, and every `net`, `net-refused` and `net-count` row is in the `calls` log.

- **AL26 A client that ignores the proxy.** As root with nft (skipped, saying so, otherwise): a test user walled as the
  agent is (its own table, matched by its uid alone), a client with the proxy variables unset (or a library that ignores
  them) connecting straight to a fake host fails, the fake host sees no connection, and the wall's drop counter grows.
  No row can be written for it: the daemon never sees a packet the wall drops (KNOWN_LIMITS says so). With the
  variables set, the same client's connection is refused by the proxy as unlisted, and is a row.
- **AL27 A redirect is judged at each hop.** Signed fake A answers 302 to signed fake B, which answers 302 to unsigned
  C: with a client that follows redirects itself (curl `-L`, Python's `urllib`), A and B are each a `net` row, and the
  hop to C is refused at its own CONNECT, before C's name is looked up, with a `net-refused` row naming C; C saw no
  connection.
- **AL28 The record never proposes this machine or a private address.** After refused requests to `127.0.0.1:784`,
  `10.1.2.3`, `[::1]:443`, `169.254.169.254`, `localhost:9000`, and a signed name refused for resolving to 127.0.0.1,
  `allowlist import --from-record` proposes none of them (each listed as left out, with why), and still proposes an
  unsigned public name refused in the same run.

## 8. Left out of v1

- **Decrypting TLS** (seeing paths, requests, answers, or the Host inside TLS). It needs a CA the agent's clients trust,
  and the proxy would then hold every login the agent sends.
- **Wildcards**, until the daemon carries the public suffix list and can refuse a wildcard on a shared domain.
- **Raw TCP and UDP** (a chain node's peer protocol, a database, QUIC).
- **Inbound connections** (webhooks).
- **A transparent proxy** for clients that ignore `HTTPS_PROXY` (it needs the agent's DNS answered by the box too).
- **Logins added on the way out** for plain HTTPS APIs, so the agent never holds an API key (the broker's forwarder,
  made general). The next step after v1, and the answer to "a secret the agent holds can leave".
- **Per-job lists** (a job narrowing the agent's list), and **more than one agent to a box**.
- **Counting requests** inside TLS.
- **Asks from a phone**: asks are answered on the local page or with a key file, as every ask is in v0.1.
- **Learn mode** (a signed window in which connections to unsigned hosts go through, to find what an agent uses). It
  lets data out to hosts the agent picks, which is what the allowlist exists to stop; `--from-record` finds the same
  hosts with nothing sent (section 3).
- **A signer that keeps keys out of the agent** (a wallet's signing key, above all), as the broker keeps logins out:
  after v1, the answer to "a secret the agent holds can leave through a signed host".
- **The broker's forwarders on this proxy**: they keep squid (785), which already does their job.
- **For the broker, not this branch: its squid rows' IPv6 drop** (`skuid "proxy"`) has `fe80::/10` and `ff00::/8`
  but not site-local `fec0::/10` (round 8 review, a note); the broker's own proxy, to be widened with its next change.
