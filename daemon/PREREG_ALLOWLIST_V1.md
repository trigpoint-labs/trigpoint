# Allowlist v1 pass lines, pre-registered 19 Dec 2026

Hashed before any allowlist code: the SHA-256 of the block between the fences (UTF-8, from the first `T` to the final
newline before the closing fence) is in PREREG_ALLOWLIST_V1.md.sha256. A near miss is a fail. Changes after today are
amendments below the block, dated, with the reason, accepted by the owner.

Said plainly (added 20 Dec 2026, with Amendment 8): the base block, AL1 to AL28, was hashed before the allowlist's
code was written. Amendments 1 to 8 and 10 to 16 were written alongside each review round's fixes, and Amendment 9 alongside
the owner's change it covers, and each was hashed when it was committed, so they are not pre-registration in the strict sense: they record what each round's fixes were held to,
not a prediction made before the code. The earlier hash lines are left as they were.

The design is ALLOWLIST_DESIGN.md, as reviewed on 19 Dec 2026 (no learn mode in v1). Every line runs scripted, with no
real network: fake hosts on 127.0.0.1, ports 21600 to 21699, a TLS test certificate made by openssl at test time and
never committed. The proxy under test is given a resolver and an address policy by the tests alone (constructor
arguments, never a command-line option or a config key); AL5 and AL28 use the real address policy.

```
TRIGPOINT ALLOWLIST v1 PASS LINES (19 Dec 2026, against ALLOWLIST_DESIGN.md as reviewed that day)

AL1 Allowed. A signed host (resolved by the test resolver to a fake TLS host) is reached through the proxy: the
    client gets the fake's answer, and one net row holds host, port, address, start, end, bytes up and bytes down
    (both above zero) and why it ended (closed).
AL2 Unlisted. An unsigned host is answered with the proxy's refusal line; the test resolver is never asked for it;
    the fake host sees no connection; one net-refused row says not-listed; the host is in the page's one item of
    refused hosts.
AL3 SNI. A CONNECT to a signed host whose ClientHello names another host is closed with no upstream connection
    (sni-mismatch); with no SNI, no-sni; with bytes that aren't a ClientHello, not-tls. Each is a row.
AL4 Ports. A signed host with no port is reached on 443 only: on 8443 it is refused (port). A signed host:8443 is
    reached on 8443.
AL5 Addresses. Under the real address policy, a signed name that resolves to any of 127.0.0.1, 10.0.0.1,
    169.254.169.254, an address in 100.64/10, 0.0.0.0, ::1, fe80::1, ::ffff:127.0.0.1, 64:ff9b::7f00:1,
    2002:7f00:1:: or the box's own address is refused (private-address) with no connection attempted; a name answering
    one public and one private address is refused. 127.1, 2130706433 and 0x7f.1 given as a host are addresses, refused
    as unsigned.
AL6 Rebinding. A resolver that answers a public address first and 127.0.0.1 after is asked once per connection, and
    the proxy connects to the address it checked.
AL7 Plain HTTP. On an http entry, an absolute-form GET whose Host matches reaches the fake HTTP host in origin form
    with Connection: close; a Host that doesn't match is refused (host-mismatch); a request with both Content-Length
    and Transfer-Encoding is refused (ambiguous-length); the same request to an entry without http is refused. A
    second request pipelined on the connection never reaches the fake host.
AL8 WebSocket. wss through CONNECT to a fake WebSocket echo over TLS, and ws with Upgrade on an http entry: frames go
    both ways, the bytes are counted, and each connection is one row.
AL9 Byte and connection limits. With up_bytes_day 10000 on a host, a client sending 20000 is cut at no more than
    10000 and one read buffer, its row says cut: up_bytes_day, and the next connection is refused (over) until the
    test clock's next day. The same holds for down_bytes_day, conns_day and the limits block's own up_bytes_day and
    down_bytes_day.
AL10 Ask. On an ask entry the CONNECT waits; allowed once with an approval, the tunnel opens; declined, it is refused;
    with no answer in the test's shortened wait, it is refused. Each is a row.
AL11 Fail closed. With the daemon stopped, a new connection is refused (daemon) and nothing is sent upstream, and an
    open one is cut when its lease runs out; with the daemon back, the refusal reaches the record. With the proxy
    stopped, the agent's connection to its port is refused by the kernel.
AL12 Restart. The proxy killed with a connection open and started again: the daemon closes that connection with a
    row (cut: egress restarted), its whole lease counted as used.
AL13 Flood. 5000 different unsigned names give at most 50 net-refused rows and a count of the rest; the page shows one
    item. 2000 allowed connections in one test minute with rows_per_min 60 give 60 net rows and net-count rows whose
    sums with them equal the 2000 connections and their bytes. conns_per_min and open_max refuse past them, counted.
AL14 The door. CONNECT 127.0.0.1:784, and a signed name resolving to 127.0.0.1 on 784, are refused. A list signing
    api.anthropic.com shows the model-API warning on the Limits page and in status.
AL15 Who. A connection to the proxy from a user that isn't the agent's (run as root; skipped, saying so, otherwise) is
    closed with nothing read, a row (not-the-agent) the first time and counted after.
AL16 Pause. While paused a new connection is refused (paused) and an open one is cut within its lease; once lifted,
    connections go through again.
AL17 The list's form. The daemon refuses to sign, naming the entry: a wildcard, a name in upper case or not ASCII, a
    name whose last label is all digits, a private or loopback address, port 0 or 70000, http on an entry with no port,
    a learn block, more than 256 entries. A list in force that the daemon can't read refuses every connection.
AL18 Import. Fixtures of a Hermes config.yaml and .env, Claude Code's settings files, .mcp.json and .claude.json, a
    langgraph.json with its .env, and code with URL literals give exactly the expected table: each host with its
    sources, and the model's API, loopback, wildcards and stdio servers left out with their reasons. Canary strings
    placed in the fixtures' secret values, URL paths, queries and user parts never appear in its output or its JSON.
    --propose opens one caps decision whose net.hosts is the signed one plus the lines marked add.
AL19 From the record. After a run against an empty list that tried three unsigned hosts (one of them 40 times),
    allowlist import --from-record lists exactly those three, each with its count and when last, and --propose opens
    one caps decision adding them; the refused rows hold host and port only, and the fake hosts saw no byte. The page
    shows them as one item with three hosts and their counts, and no push is sent.
AL20 Redirects. A fake host answering 302 to an unlisted host: the client's next CONNECT is refused.
AL21 Malformed. A request line past 16 KB, headers not done in 10 seconds (test clock), a ClientHello past 16 KB, a
    CONNECT with userinfo or two Host headers: each is closed with nothing sent upstream, and is a row.
AL22 DNS. A resolver that fails: refused (dns), a row.
AL23 The wall. agent-wall-check passes the new wall and fails the old one, one with 788 missing, and one with the
    proxy user's rows missing or reordered (as text always; with nft as root where it can run).
AL24 Real clients. Through the proxy to the fake hosts, each skipped where it isn't installed: curl, Python's urllib,
    requests and httpx, Node's fetch with NODE_USE_ENV_PROXY=1, and Claude Code with egress.env set, whose model calls
    still go straight to a scripted door (NO_PROXY) while its WebFetch of a signed fake host goes through the proxy.
AL25 The record checks out. After AL1 to AL22 and AL26 to AL28 the place passes trigpoint-verify against the owner
    key, and every net, net-refused and net-count row is in the calls log.
AL26 A client that ignores the proxy. As root with nft (skipped, saying so, otherwise): a test user walled as the agent
    is, by its uid alone, connecting straight to a fake host with the proxy variables unset, fails; the fake host sees
    no connection and the wall's drop counter grows. No row can be written for it (the daemon never sees a packet the
    wall drops). With the variables set, the same client is refused by the proxy as unlisted, and that is a row.
AL27 A redirect is judged at each hop. Signed fake A answers 302 to signed fake B, which answers 302 to unsigned C:
    with a client that follows redirects itself (curl -L, Python's urllib), A and B are each a net row, and the hop to
    C is refused at its own CONNECT, before C's name is looked up, with a net-refused row naming C; C sees no
    connection.
AL28 The record never proposes this machine or a private address. After refused requests to 127.0.0.1:784, 10.1.2.3,
    [::1]:443, 169.254.169.254, localhost:9000, and a signed name refused for resolving to 127.0.0.1, allowlist import
    --from-record proposes none of them (each listed as left out, with why), and still proposes an unsigned public name
    refused in the same run.
```

## Amendment 1 (proposed, waiting for the owner), 20 Dec 2026, after the outside review's round 1

The review's round 1 found plain HTTP the source of its high finding and one medium (H1, M1), the proxy's answers let
out of the door wall by their source port (M2), an upgrade of an existing box that stopped its units (M3), and eight
lows. The fixes were directed in the round 1 fix list: plain HTTP is out of v1, the walls key on connection state, the
upgrade has its blocks, and each low is fixed. These lines replace AL5, AL7, AL8, AL17 and AL23 as written above, and
add AL29 and AL30. The block's SHA-256 (same rule as above) is in PREREG_ALLOWLIST_V1.md.sha256.

```
TRIGPOINT ALLOWLIST v1 AMENDMENT 1 (20 Dec 2026, after the outside review's round 1)

AL5 Addresses (amended). As written above, and also ::7f00:1, ::ffff:0:7f00:1 and 168.63.129.16 are refused
    (private-address); the box's own address is a public address the proxy is told is its own, so its own-address
    rule, and no range, is what refuses it.
AL7 Plain HTTP (amended). Plain HTTP isn't carried in v1. Any request that isn't CONNECT (an absolute-form GET or POST,
    with or without a matching Host, with both Content-Length and Transfer-Encoding, two pipelined, an origin-form
    request) is refused with plain-http and a net-refused row naming its host, even when that host and port are on the
    list, and the fake hosts see no request and no connection.
AL8 WebSocket (amended). wss through CONNECT to a fake WebSocket echo over TLS: frames go both ways, the bytes are
    counted, and the connection is one row. ws with Upgrade is refused as AL7 says.
AL17 The list's form (amended). As written above, except that any entry with http is refused (plain HTTP isn't carried
    in v1), and also refused: 168.63.129.16, [::7f00:1], [::ffff:0:7f00:1], and a name only a private network
    resolves (ending .internal, .local, .lan, .home.arpa, .localdomain, .svc and their kin).
AL18 Import (added to). An http:// or ws:// URL is left out, saying plain HTTP isn't carried; a name only a private
    network resolves is left out; the user part of a URL never prints, whatever it holds (a canary password with a
    raw @ and a placeholder); a .claude folder that is a link out of the folder named isn't read, and a source read
    through a link inside it is labelled by its real path. A change proposed from the command line keeps each line's
    sources, and the page shows them.
AL23 The walls (amended). As written above, and also: as root with nft, unshare and /dev/net/tun (skipped, saying so,
    otherwise), real packets through the shipped rows of both walls in a network namespace of their own, from the
    agent's user, the proxy's user and another user, to each port on the loopback, a public address and a metadata
    address, plainly and from source port 788: the agent's user reaches only 782, 784 and 788 (and with the broker
    783, 786, 787), the proxy's user only 782 and the public address, the other user everything; the door wall with
    its old source-port row lets the proxy's user reach 781 from source port 788, and the shipped one doesn't.
AL29 Upgrade. As root in a mount and network namespace of its own, a box installed by the release candidate's door
    README (9fe172a) runs the current door README's upgrade block and step 4c: the wall, the daemon, the door and the
    egress proxy start (their own checks run) and the wall check passes; the same block without its useradd line
    leaves the wall down. The broker's upgrade block makes the proxy's user before it installs and restarts the wall,
    then installs the proxy's unit, token and egress.env; the release candidate's broker wall loads, the new one
    doesn't before the user exists and does after. agent.service reads egress.env only if it is there.
AL30 Gaps on the record. Refusals the proxy couldn't keep while the daemon was unreachable reach the record as one
    lost row with their count once it answers; a fault in a connection is a net row ended error: (its kind) at once,
    with its leases counted whole; a connection refused after the daemon let it start gives back a row slot only to
    the minute it opened in.
```

## Amendment 2 (proposed, waiting for the owner), 20 Dec 2026, after the outside review's round 2

The review's round 2 found no way out without a signature, and two mediums: a connection counted past rows_per_min
wasn't on the record while it stayed open (M1), and one signature on the page added every proposed host, those from
files the agent can write included (M2); and six lows. The fixes were directed in the round 2 fix list. These lines
replace AL13, AL16, AL19, AL26, AL28 and AL29 as written above or in Amendment 1, add to AL18, and add AL31 and AL32.
The block's SHA-256 (same rule as above) is in PREREG_ALLOWLIST_V1.md.sha256.

```
TRIGPOINT ALLOWLIST v1 AMENDMENT 2 (20 Dec 2026, after the outside review's round 2)

AL13 Flood (amended). As written above, and also: 61 connections in one minute with rows_per_min 60, the last kept
    open three hours: its start is a count, it has a still_open row each hour, and its end is a row.
AL16 Pause (amended). As written above, and also: with the agent reading nothing while the host keeps sending, the
    proxy still renews by the lease's clock, so a pause cuts the connection within its lease (6 s in the test), and
    what the kernel still held for the agent is dropped. A lease that runs out with no word from the proxy is counted
    whole and never renewed, its open_max slot held until the proxy closes it; its row then has what the proxy says
    moved beside what was counted.
AL18 Import (added to). Nothing that isn't a host is shown or proposed: a URL whose user part holds a / ? or #, an @
    after a URL's host part, a host part that isn't exactly HOST[:PORT], a .env value under a name other than those
    ending _URL, _BASE_URL, _HOST, _ENDPOINT or _API_BASE (or the known login names, by name alone), a value that
    isn't a URL or a host, and a --hosts line that isn't a host (said as "line N isn't a host"). The review's
    canaries appear nowhere in the output or the JSON.
AL19 From the record (amended). As written above, except that the three hosts, tried by the agent, start unticked:
    --propose opens no decision until --tick names them, and then one decision adding them.
AL26 A client that ignores the proxy (amended). The wall's part runs in a network namespace of its own, never this
    machine's: a fake host there, a table walling the test user there; the user's direct connection fails, the fake
    host sees none, and the drop counter grows; no table is left on this machine. The proxy's part (the same user, the
    proxy variables set, refused as unlisted, a row) needs no wall and runs as before.
AL28 The record never proposes this machine, a private address or a model's API (amended). As written above, and a
    model API's host the agent tried (api.openai.com, api.anthropic.com) is in neither the page's item nor
    net/record's lines to add (left out, with why).
AL29 Upgrade (amended). As written in Amendment 1, from the release candidate 6f7545d.
AL31 An injected host rides along. As root: the owner's list (a file only root writes) and the agent's .mcp.json (a
    folder another user owns), into which an extra host was written, imported together with --propose: the extra host
    starts unticked, marked "from a file the agent can write"; the decision opened holds the owner's lines only;
    signed, the list doesn't hold the extra host, which waits on the page, unticked, until the owner ticks it or drops
    it. On the page (e2e), a line marked so starts unticked, and signing the ticked lines leaves it out.
AL32 The README's check. The door README's check, run against the bench: over HTTPS through the proxy, an unsigned
    host and 127.0.0.1:784 each get X-Trigpoint-Why: not-listed (the daemon's judgement); a signed fake host is let
    through; with the daemon unreachable the same check says daemon, never not-listed.
```

## Amendment 3 (proposed, waiting for the owner), 20 Dec 2026, after the outside review's round 3

The review's round 3 found no way out without a signature, and two mediums, both from guessing from file ownership
whether the agent could have written an import's source: the guess could be raced through links (M1), and on a
Mac's shared folder the agent's writes belong to the owner (M2). The guess is gone: every imported line starts
unticked. And five lows. The fixes were directed in the round 3 fix list. These lines replace AL31 as written in
Amendment 2 and add to AL14, AL16, AL17, AL18 and AL23. The block's SHA-256 (same rule as above) is in
PREREG_ALLOWLIST_V1.md.sha256.

```
TRIGPOINT ALLOWLIST v1 AMENDMENT 3 (20 Dec 2026, after the outside review's round 3)

AL14 The door (added to). A model API's host is one on the list or under one, or a cloud's per-region form:
    bedrock-runtime.REGION.amazonaws.com and .api.aws, bedrock.REGION.api.aws, RESOURCE.openai.azure.com,
    .cognitiveservices.azure.com and .services.ai.azure.com, aiplatform.googleapis.com and its regional forms,
    generativelanguage.googleapis.com, api.mistral.ai, openrouter.ai, api.groq.com, api.x.ai, api.deepseek.com and the
    others the list names; api.github.com, s3's and storage.googleapis.com aren't. A change that would sign one,
    typed or kept for the page, carries a warning before it is signed, and the page shows it above the signature.
AL16 Pause (added to). CONNECT, 200, the owner pauses, and the agent sends its ClientHello 9 s later: the outside
    connection doesn't open (the fake host sees none), and the refusal is a row (paused).
AL17 The list's form (added to). A per-host limit or a net.limits value past 2^53-1 is refused, naming the entry.
AL18 Import (added to). A WebFetch rule's text, a wildcard whose rest isn't a host, a name with no dot, and an MCP
    server's name are never shown or put in the JSON (the review's canaries appear nowhere); sources are a file and
    line with a fixed label.
AL23 The walls (added to). The broker's trigpoint-wall-check egress passes the shipped broker wall and fails one
    without the proxy's rows, with one missing or moved, without the loopback's answers by connection state, without
    the agent's marked row to 788, or with a range opened: as text always, and as loaded by nft in a namespace of its
    own.
AL31 An imported host is a suggestion (amended). The owner's list and the agent's .mcp.json, into which an extra host
    was written, imported together with --propose: every line, from either file, starts unticked, and no decision is
    opened; the page keeps each line with the files it came from. Ticking every line from the owner's file (the
    page's button for it) and signing leaves the extra host off the list, still waiting unticked. --tick HOST names a
    line as typed, and the decision holds that line only. On the page (e2e): no imported line starts ticked; one
    button ticks every line from one file and no other; signing the ticked lines leaves the rest out; a host typed
    on Limits is offered for one signature, a model API's host with its warning shown first.
```

## Amendment 4 (proposed, waiting for the owner), 20 Dec 2026, after the outside review's round 4

The review's round 4 found no way out to an unsigned host but through a signed host's CDN with Encrypted Client Hello
(M2), and a close lost while the daemon was away, which kept a connection open on the record and its slot taken for
good (M1); and three lows. The fixes were directed in the round 4 fix list. These lines add to AL11, AL14, AL16 (whose
lease clause in Amendment 2 they replace), AL17 and AL18, and add AL33. The block's SHA-256 (same rule as above) is in
PREREG_ALLOWLIST_V1.md.sha256.

```
TRIGPOINT ALLOWLIST v1 AMENDMENT 4 (20 Dec 2026, after the outside review's round 4)

AL11 The daemon stops (added to). The connection cut while the daemon was away is closed on the record (cut:
    daemon) once it answers again: the proxy keeps the close and sends it after a fresh hello. The review's case:
    open_max 2; A opens; the daemon stops; the agent closes A; the daemon starts again: A has its ending row, the
    daemon counts no connection open, and B and C are both let through.
AL14 The door (added to). models.github.ai, models.inference.ai.azure.com, integrate.api.nvidia.com,
    dashscope.aliyuncs.com, dashscope-intl.aliyuncs.com, api.sambanova.ai, api.hyperbolic.xyz, api.replicate.com,
    api.ai21.com, open.bigmodel.cn, gateway.ai.cloudflare.com and Bedrock in China
    (bedrock-runtime.cn-north-1.amazonaws.com.cn) are model APIs. The warning says the list is a best effort.
AL16 Pause and leases (amended: replaces Amendment 2's sentence on a lease that runs out). A lease that runs out
    with no word from the proxy closes the connection on the daemon's side: its whole lease counted, one net row
    ending "cut: lease ran out with no word from the proxy", its open_max slot freed, and no still_open rows after. A
    renewal after that is refused (lease-ran-out); a close after that is one net-late-close row on the same
    connection id, with no count changed and no second ending row, and a second late close is refused.
AL17 The list's form (added to). An entry written HOST:443 is HOST on every path: GET net (so allowlist check, show
    and the Limits page), today's counts, the pending change, add (refused: on the list already) and remove (either
    form).
AL18 Import (added to). A file named with ESC, CR and a newline under --scan: the table shows each as a visible
    escape (\x1b, \x0d, \x0a), never raw, and adds no line.
AL33 Hidden names are refused. A ClientHello whose outer SNI is a signed host and which carries encrypted_client_hello
    (0xfe0d), or one carrying the older ESNI (0xffce), is refused before anything goes upstream: the fake host sees no
    connection, and the refusal is a net-refused row (ech). An ordinary ClientHello to the same host goes through.
```

## Amendment 5 (proposed, waiting for the owner), 20 Dec 2026, after the outside review's round 5

The review's round 5 found no way out to an unsigned host, and one medium: the backstop counted the daemon's own
downtime as the proxy's silence, so after a daemon outage past it every connection open was ended "lease ran out
with no word from the proxy", its whole lease counted (M1); and five lows. The fixes were directed in the round 5 fix
list. These lines add to AL16 and AL18 and add AL34. The block's SHA-256 (same rule as above) is in
PREREG_ALLOWLIST_V1.md.sha256.

```
TRIGPOINT ALLOWLIST v1 AMENDMENT 5 (20 Dec 2026, after the outside review's round 5)

AL16 Pause and leases (added to). When the daemon starts, every connection open on its record gets the backstop's
    grace (150 s) again from the start. The review's outage: a connection moves 2,000 up and 5,000 down; the daemon
    is down 240 s; a new daemon on the same state ticks; then the proxy's hello and kept close arrive: the connection
    ends "cut: daemon" with 2,000 and 5,000, there is no backstop row and no net-late-close, and today's counts are
    2,000 and 5,000. A connection with no word for the grace after a start is closed by the backstop then, not before.
    A late close after the backstop brings today's counts down to what the proxy says moved (never below what it had
    said before, never raised, the same day only), and its one net-late-close row has the counted and corrected
    figures; a second late close is refused.
AL18 Import (added to). A URL with port 0 and a .env host with port 99999 are left out as "(not a host)" with their
    files and lines, and the owner's real host is proposed. A change with one good line and two that can't be signed
    keeps the good one for the page and names the two it dropped, with why. A file name with U+2215 shows as \u2215 in
    the table and on the page's "Tick all from" button. --tick HOST:443 and --tick in upper case tick the line HOST.
AL34 A ClientHello over several records. One whose first record carries one byte, and one over three records, are
    put together and reach the signed host; one with ECH in a later record is refused (ech); one whose handshake
    says more than 16 KB is refused (too-long).
```

## Amendment 6 (proposed, waiting for the owner), 20 Dec 2026, after the outside review's round 6

The review's round 6 found no high and no medium, no way out, and seven lows and two notes. The fixes were directed in
the round 6 fix list. These lines add to AL16, AL18, AL23 and AL34, amend AL30's fault clause, and add AL35. The block's SHA-256 (same rule as
above) is in PREREG_ALLOWLIST_V1.md.sha256.

```
TRIGPOINT ALLOWLIST v1 AMENDMENT 6 (20 Dec 2026, after the outside review's round 6)

AL16 Pause and leases (added to). A fault in the relay after bytes moved: the close says error and reports, measured,
    what the proxy's meter saw move. After the backstop, a late close with measured counts refunds down to them; one
    without (counts it can't vouch for) refunds nothing and says counts unknown; on time, a fault's measured counts
    count, an unmeasured one counts the whole lease. A connection refused after the daemon's yes and closed late is
    a net-refused row (the refusal counts and --from-record see it), its lease refunded to nothing. A daemon
    restarted every 60 s for 5 minutes: the backstop fires once the first start's grace (150 s) has run out.
AL18 Import (added to). 257 lines and the owner's ticked host: the decision opens for the owner's line alone, the 258
    lines are all kept for the page (the owner's first), and a note says a list signs 256 lines at most. A file named
    h\xf4tes.txt (a backslash, x, f, 4) and one named hôtes.txt are two labels on the CLI and two buttons on the page.
    propose --tick of a line the daemon drops says so, opens no decision and exits 1, with no traceback.
AL23 The walls (added to). Both walls drop for the proxy's user, and both checks require, 64:ff9b::/96,
    64:ff9b:1::/48, 2001::/32, 2002::/16, ::ffff:0:0/96 and ::ffff:0:0:0/96; a wall without NAT64's, 6to4's or
    Teredo's prefix fails its check. The proxy refuses an address in any of those forms outright.
AL34 A ClientHello over several records (added to). The review's hello over 1-byte records, read in 4,096-, 512- and
    60-byte pieces, costs under 100 ms of CPU at each size; a hello over 64 records reads whole, over 65 is refused
    too-long; a hello read one byte at a time is read once.
AL30 Gaps on the record (amended: its fault clause). A fault in a connection is a net row ended error: (its kind)
    at once, with what the proxy's meter measured moving (nothing, for a fault before the outside connection); a
    close that can't vouch for its counts counts its leases whole.
AL35 An unreadable state. A net.json that can't be read: every connection refused (state-unreadable, a row), the file
    never written over, the list's warnings saying so; moved aside, the daemon started again lets a signed host
    through.
```

## Amendment 7 (proposed, waiting for the owner), 20 Dec 2026, after the outside review's round 7

The review's round 7 found no high and no medium, no way out, and three lows and four notes. The fixes were directed in
the round 7 fix list. These lines add to AL16, AL18 and AL22, amend AL23's IPv6 list and AL35, and add AL36. The
block's SHA-256 (same rule as above) is in PREREG_ALLOWLIST_V1.md.sha256.

```
TRIGPOINT ALLOWLIST v1 AMENDMENT 7 (20 Dec 2026, after the outside review's round 7)

AL16 Pause and leases (added to). A close, or the proxy's hello, while the daemon's state can't be read is answered
    retry later: the proxy keeps the close (as when the daemon is down) and tells it after a fresh hello once the
    state is back, and the close is then taken as on time.
AL18 Import (added to). 1,000, 3,000 and 10,000 lines planted in a folder the agent writes, imported with the
    owner's list and --tick owner.example: exit 0, the owner's decision opens, what is sent fits one call to the
    daemon (the owner's line first) and a note says how many lines were left out; no "isn't the daemon". A body the
    owner's API refuses as too large (HTTP 413) is said as too large. A name whose text is another, long name's cut
    label shows as a different label; the page's "tick all from" buttons group lines by each origin's id (from its
    whole text), so two files whose names show alike are two buttons, each ticking its own lines.
AL23 The walls (amended: the IPv6 list; added to). Both walls drop for the proxy's user, and both checks require,
    2001::/23 in place of 2001::/32, and also 192.88.99.0/24, 3fff::/20 and fec0::/10 (with fe80::/10 and ff00::/8,
    one range from fe80:: to the end, as nft lists it); a wall without any of them, or with 2001::/32 in place of
    2001::/23, fails its check.
AL22 DNS (added to). The proxy looks a signed name up as an absolute name: a resolver with a search domain, given
    a name that doesn't resolve, is never asked for name.<search domain>.
AL35 An unreadable state (amended). A net.json that can't be read: every connection refused (state-unreadable), the
    file never written over, the list's warnings saying so. The review's 500 refusals (80 hosts 5 times each, the
    signed host 100 times): 50 rows, and in memory 500 refused, 200 repeats, 250 past the 50 rows and 31 hosts past
    the first 50, shown by status, allowlist show and the page. Mended, moved aside or reset (allowlist
    reset-state, the file kept beside, renamed), the next tick takes it up with no restart, and one net-unreadable
    row has those totals; a daemon stopped meanwhile writes that row first. A signed host then goes through.
AL36 Counts that start again. A start with no net.json that isn't the first, and a state moved aside or reset, are
    each one net-counts-restarted row saying why; the first start, and a state mended, are none.
```

## Amendment 8 (proposed, waiting for the owner), 20 Dec 2026, after the outside review's round 8

The review's round 8 found no high and no medium, no way out, and seven lows and a note. The fixes were directed in
the round 8 fix list. These lines add to AL5, AL18, AL35 and AL36, and amend AL23's IPv6 list. The header's new
paragraph says what the amendments are; this block says the same, so the earlier blocks and their hashes stay as
they were. The block's SHA-256 (same rule as above) is in PREREG_ALLOWLIST_V1.md.sha256.

```
TRIGPOINT ALLOWLIST v1 AMENDMENT 8 (20 Dec 2026, after the outside review's round 8)

What the amendments are. The base block, AL1 to AL28, was hashed before the allowlist's code. Amendments 1 to 8 were
    written alongside each review round's fixes and hashed when committed: not pre-registration in the strict sense.
AL5 Addresses (added to). 5f00::1 and 100:0:0:1::1 are refused (IANA lists 5f00::/16 and 100:0:0:1::/64 as not
    globally reachable, and Python takes them as global); 5f01::1 and 100:0:0:2::1 are not.
AL18 Import (added to). A 413 without the daemon's proof, to pause or to an allowlist command, is "isn't the daemon";
    only a proved 413 is "too large". 5,000 hosts planted in one file that sort first, beside the owner's file of
    10, nothing ticked: all 10 of the owner's lines reach the page, the owner's file first, and a note names the
    planted file with how many of its lines were kept and left out. The Mac's propose-list step, given the same
    5,000 and 10 as an import's --json file, passes them on and the owner's 10 reach the page.
AL23 The walls (amended: the IPv6 list). Both walls drop for the proxy's user, and both checks require, 100::/63 in
    place of 100::/64, and 5f00::/16; a wall without 5f00::/16, or with 100::/64 in place of 100::/63, fails its
    check.
AL35 An unreadable state (added to). The review's probe, part B: with the state unreadable, 3 plain HTTP requests and
    1 CONNECT through the proxy are 4 refusals on the page (3 plain-http, 1 state-unreadable), none held by the
    proxy, and the spell's net-unreadable row counts 4. The review's forced interleaving (the state reset between the
    look at it and the counting) gives a state-unreadable refusal and a net-refused row, never an exception.
AL36 Counts that start again (added to). A connection open when the state went unreadable, its close kept by the
    proxy, then the owner's reset: the net-counts-restarted row says 1 connection was open, and the close is one
    net-orphan-close row with what the proxy measured, counted into today's bytes; told again, it is taken and
    nothing more is written.
```

## Amendment 9 (proposed, waiting for the owner), 20 Dec 2026, after the owner's decision on refused hosts

The owner decided: "Refused hosts must show up on the page unticked so the owner can tick them." This line adds AL37.
Like Amendments 1 to 8, it was written alongside the change it covers and hashed when committed. The block's SHA-256
(same rule as above) is in PREREG_ALLOWLIST_V1.md.sha256.

```
TRIGPOINT ALLOWLIST v1 AMENDMENT 9 (20 Dec 2026, after the owner's decision on refused hosts)

AL37 Refused hosts on the page. A host refused as unlisted (or on another port) is on the Limits page and in
    allowlist show, the most recent first, with how many times it was refused and when last; a refusal for a pause
    or anything else isn't. Every line starts unticked; a line the owner typed starts ticked, nothing else. A host
    that can't be signed (a local name, a private or loopback address) says why and takes no tick; a model's API
    has its warning and takes no tick. The daemon keeps the owner's ticks: a reload keeps them, and one signature
    adds every ticked line, refused hosts and proposed lines alike. Signed, a host leaves the list; removed and
    refused again as unlisted, it comes back unticked, counted from then. A flood of 5,000 refused hosts leaves 200
    lines, says how many were left out, keeps a line ticked before it (still ticked), and Limits opens in under 5
    seconds. Today has one plain line with the count, not an item under Needs you. End to end on the page: refused,
    shown unticked, ticked, signed, gone, removed, refused, back.
```

## Amendment 10 (proposed, waiting for the owner), 20 Dec 2026, after the outside review's round 9

The review's round 9, of the release candidate with the allowlist merged, found no high, one medium and five lows; the
candidate's CI found Node's fetch ignoring the proxy on Node 20. These lines amend AL37, AL24 and AL29. Like the
others, it was written alongside the fixes and hashed when committed. The block's SHA-256 (same rule as above) is in
PREREG_ALLOWLIST_V1.md.sha256.

```
TRIGPOINT ALLOWLIST v1 AMENDMENT 10 (20 Dec 2026, after the outside review's round 9)

AL37 Refused hosts on the page (amended). A tick goes when a caps change that adds or removes its host is recorded,
    by any route: a host typed with allowlist add, signed with trigpoint-disc approve and trigpoint-daemon approval,
    removed the same way and refused again comes back unticked, with nothing ticked for a signature, with no view
    read on the way. Once the list holds 200 hosts, a new host takes the place only of a line first listed 10
    minutes ago or more, and never of a ticked one; else it is counted as left out: a host refused once before a
    flood of new hosts can be ticked at any point in it, through the real proxy. A tick on a line that has gone is
    refused with a plain message. The left-out line says the record names the first 50 refusals and up to 50 more
    hosts a run, so some may not be listed anywhere. A signature leaves a pending change's lines it didn't sign
    waiting; ticked refused hosts and ticked proposed lines are one decision.
AL24 Real clients (amended: node). Node's own fetch without NODE_USE_ENV_PROXY goes direct: where no wall is, it fails
    closed (refused, no such name, a failed lookup or a timeout) and the stand-in host sees no connection; on Node
    22.21.0 or later (22) and 24.0.0 or later, with NODE_USE_ENV_PROXY=1, it goes through the proxy.
AL29 Upgrade (amended). From the release candidate without the allowlist, 9f0fca5.
```

## Amendment 11 (proposed, waiting for the owner), 20 Dec 2026, after the outside review's round 10

The review's round 10 found no high and no medium, no way out, and four lows. These lines amend AL37 (they replace
Amendment 10's sentences on a full list). Like the others, it was written alongside the fixes and hashed when
committed. The block's SHA-256 (same rule as above) is in PREREG_ALLOWLIST_V1.md.sha256.

```
TRIGPOINT ALLOWLIST v1 AMENDMENT 11 (20 Dec 2026, after the outside review's round 10)

AL37 Refused hosts on the page (amended: replaces Amendment 10's sentences on a full list). Once the list holds 200
    hosts, a new host takes the place of the unticked line refused least lately (its count of refusals halved every
    half hour; the one refused longest ago among equals), never of a ticked one. A new host a second for an hour,
    and a host the agent needs tried every minute: the needed host is listed within 3 minutes of the list filling
    and stays; a host refused once before the flood is pushed out unless ticked; a ticked line stays. A tick on a
    host never listed says it was never on the list; on one just pushed out, that it has gone. A proposed line
    signed leaves the kept proposal: removed later, it isn't proposed again. A new proposal (allowlist add, remove,
    import --propose, propose) joins the waiting one, one line a key: an import's three lines waiting, then allowlist
    add example.com, are four lines waiting. Two ticks at once both stay.
```

## Amendment 12 (proposed, waiting for the owner), 20 Dec 2026, after the outside review's round 11

The review's round 11 found no high, one medium and six lows. These lines amend AL37 (they replace Amendment 11's
sentences on a full list and on a tick of a host not listed, and add to the rest). Like the others, it was written
alongside the fixes and hashed when committed. The block's SHA-256 (same rule as above) is in
PREREG_ALLOWLIST_V1.md.sha256.

```
TRIGPOINT ALLOWLIST v1 AMENDMENT 12 (20 Dec 2026, after the outside review's round 11)

AL37 Refused hosts on the page (amended). A new proposal naming a line already waiting leaves it as it is: allowlist
    add api.data.example with a byte limit and ask, then an import naming it: it keeps its settings, source, typed
    mark and tick, the import says it was left as it was, and the page's change signs it with its settings. Only
    the owner's own typing with other settings replaces it, and then it is unticked. The signing panel shows each
    line whole, and a change whose line differs from the one shown in its settings only is not offered for a
    signature. At most 10 new hosts a minute enter the list, past that counted only. A host listed before a flood of
    4 new names a second and refused every minute stays listed for 30 minutes of it; against an agent adding 10 new
    names a minute, a host first refused mid-minute once the list is full, then every minute, is listed within a
    minute and stays. A tick on a host not listed says it was not on the list since the filter's start (the state's,
    a reset's, a move's, or the first use of a state from before it), turning into "if it was, it has gone" once
    many hosts have been listed. A typed line waiting is never left out by two imports of 4,096 lines. allowlist add
    during a tick on another line, and a caps change dropping a tick during another tick: every tick as it should be.
```

## Amendment 13 (proposed, waiting for the owner), 20 Dec 2026, after the outside review's round 12

The review's round 12 found no high, one medium and six lows. These lines amend AL37: they replace Amendment 12's
sentences on an import naming a waiting line, on the flood and on a tick of a host not listed, and add to the rest.
Like the others, it was written alongside the fixes and hashed when committed. The block's SHA-256 (same rule as
above) is in PREREG_ALLOWLIST_V1.md.sha256. The allowlist tests' ports, 21680 to 21699 until now, are the test kit's
port(7800) to port(7819), moved by TPD_TEST_PORT_BASE (21620 to 21639 with the base 21600, inside the 21600 to 21699
named above).

```
TRIGPOINT ALLOWLIST v1 AMENDMENT 13 (20 Dec 2026, after the outside review's round 12)

AL37 Refused hosts on the page (amended). --tick is a tick, never typing: allowlist add api.data.example with a byte
    limit and ask, then allowlist import --propose --tick api.data.example: the line waits as it was (settings,
    source, typed mark) and is ticked, the import says it was left as it was and ticked as it waits, with its
    settings, and the decision it opens signs them. Only allowlist add with other settings replaces a waiting line:
    its decision signs the settings typed, and the page's tick on the line goes. At most 10 new hosts a minute enter
    the list, past that counted only. An agent can keep a host off this list, or push one off it, by naming its own
    hosts. Any host can always be typed, and ticked lines are never pushed out. A tick on a host not listed says it
    was not on the list since the filter's start, never of a host listed then (a state from before the filter
    starts it with every host listed in it), and never "since None"; it turns into "if it was, it has gone" once
    many hosts have been listed. A proposal dropped because every line of it is signed never takes with it one
    merged meanwhile.
```

## Amendment 14 (proposed, waiting for the owner), 20 Dec 2026, after the outside review's round 13

The review's round 13 found no high, no medium and four lows. These lines add to AL37. Like the others, it was
written alongside the fixes and hashed when committed. The block's SHA-256 (same rule as above) is in
PREREG_ALLOWLIST_V1.md.sha256. The allowlist's browser test takes TPD_E2E_PORT, or TPD_TEST_PORT_BASE + 80, or a
random port from 17781 to 18780, no longer 21660.

```
TRIGPOINT ALLOWLIST v1 AMENDMENT 14 (20 Dec 2026, after the outside review's round 13)

AL37 Refused hosts on the page (amended). The command line prints a line ticked with --tick as its decision signs
    it: allowlist add api.data.example with a byte limit and ask, then allowlist propose FILE --tick
    api.data.example with other settings in the file: the [x] line shows the byte limit and ask, a note says "the
    waiting line's settings are signed: ...; the file's settings were not used", and the decision's change lines
    show each field's value. A state that kept the filter of hosts ever listed without its start time (round 10's)
    is given a start with every host listed then put in the filter: a tick on one of them pushed out later never
    says it was not on the list since then.
```

## Amendment 15 (proposed, waiting for the owner), 20 Dec 2026, after the outside review's round 14

The review's round 14 found no high, no medium and six lows. These lines amend AL37 (they replace Amendment 14's
sentence on a filter kept without its start, and add to the rest). Like the others, it was written alongside the fixes
and hashed when committed. The block's SHA-256 (same rule as above) is in PREREG_ALLOWLIST_V1.md.sha256. The
allowlist's browser test takes TPD_TEST_PORT_BASE + 85 when that is set, not + 80 as Amendment 14 said.

```
TRIGPOINT ALLOWLIST v1 AMENDMENT 15 (20 Dec 2026, after the outside review's round 14)

AL37 Refused hosts on the page (amended). The command line prints as [x], and counts, only the lines its decision
    adds, each with the settings it signs: a ticked line already signed says "already on the allowlist with {...};
    not in this decision", one left out says so, and a host written twice (HOST and HOST:443) is one [x] line, the
    other saying "same host as ..."; the note that a waiting line's settings are signed shows only for a line that
    was waiting. A line whose settings are text or a list is left out with its reason, and the owner's other lines
    stay. A decision's change lines say "add host X with {...}" and "remove host X". A filter of hosts ever listed
    kept by earlier code, with or without its start, starts again with every host listed then.
```

## Amendment 16 (proposed, waiting for the owner), 21 Dec 2026, after the box run and the outside review's round 15

The box run of 21 Dec 2026 showed a `systemctl restart` of the proxy charging an open connection its whole lease for a
few KB that moved. The proxy now drains when it is stopped; these lines add to AL12. Like the others, it was written
alongside the fix and hashed when committed. The block's SHA-256 (same rule as above) is in
PREREG_ALLOWLIST_V1.md.sha256. Departure recorded: a stopped proxy's open connections now end `cut: egress stopped`
(with measured counts), where they ended `cut: egress restarted` (with the whole lease) at the proxy's next start.

```
TRIGPOINT ALLOWLIST v1 AMENDMENT 16 (21 Dec 2026, after the box run of 21 Dec and the outside review's round 15)

AL12 Restart (added to). The proxy killed with a connection open (SIGKILL) and started again: as before, the daemon
    closes that connection with a row (cut: egress restarted), its whole lease counted as used. The proxy stopped or
    restarted (SIGTERM) with a connection open and the daemon up: within 2 seconds the connection's row ends cut:
    egress stopped, with at least the bytes that moved and well under the lease; a connection still being set up then
    is refused (refused: egress-stopping) and goes no further upstream; the command exits 0. A close the proxy can't
    tell in those 2 seconds is lost at exit and counted as for a kill.
```
