# Known limits of the tool broker (v0)

What the broker does not do, or does only within limits, in one place. README.md and DEPLOY.md say each of these
where it belongs; this file gathers them. PREREG_BROKER_V0.md's Amendments 4, 5 and 6 name this file.

## Logins out of the servers (PREREG Amendment 6)

No server is given its service's login: each gets a stand-in, and the broker's forwarder adds the login on the way
out. The limits of that:

- **The forwarder answers a connection before it knows who made it.** The wall lets the agent's user reach the
  forwarder's ports, so that an attempt reaches the forwarder: the first attempt is a row on the record, and repeats
  are counted (D5; BL12); a caller's refusals are at most two events and two reports a minute, the second with
  the minute's count, which the daemon adds to the record: the full count reaches the record, as a row plus a count
  (D5); the forwarder then knows the caller before it reads a byte (on a box by the wall's mark on the server's
  user's connections, which needs `net.ipv4.tcp_fwmark_accept = 1`; on the bench by `/proc/self/net/tcp`) and
  closes on anyone but the service's server. The agent's connection is accepted and closed; nothing it sends is read, and nothing goes out. A wall-only
  block would leave no row (the owner's choice, Amendment 6).
- **What the wall refuses leaves no row.** The agent's user's packets its wall rows refuse (any port but its own and
  the forwarders') are counted in the wall's named counter, which root reads with `nft list counter inet trigpoint
  agent_refused`; reading it into a row would need rights over the wall the broker doesn't have (review M1).
- **What a service sends back, the server reads.** The forwarder masks the login's listed forms in an answer (raw,
  base64 and base64url, %XX, its first 12): a login a service echoes in another form (spaced out, split, encoded
  another way, as someone might paste it into a Slack message) reaches the server, and from it the agent. The
  services don't echo their own login.
- **The backstop is exact-match only.** On what the agent gets, it looks for the same listed forms and nothing else.
  The old redactor's decoding and piece-chaining are gone with it.
- **GitHub's server runs in its GitHub Enterprise layout** (`GITHUB_HOST` at the forwarder): `search_issues`
  searches by GitHub's search syntax, not in plain words, and `pull_request_review_write` takes no
  `resolutionReason`. At start it looks for `raw.127.0.0.1` (a GitHub Enterprise check); that fails, as it should.
- **Redirects to another host aren't followed.** `get_job_logs` (GitHub answers it with a redirect to its log
  storage) and any download GitHub redirects elsewhere fail with HTTP 502 from the forwarder.
- **A request body needs a Content-Length** (411 otherwise) and is at most 32 MB (413): an upload larger than that
  fails.
- **A forwarder serves at most 32 of its server's connections at once**; one more is answered 503 and closed (a
  server's call then fails, and can be made again). Anyone else's connection is answered 403 on the accepting thread
  and takes none of the 32 (review M3).
- **A GitHub App's tokens are minted by the broker** (an hour each, minted on demand and renewed on the first request
  made within ten minutes of expiry or later; an idle broker renews none), signed with the `openssl` command (the
  standard library has no RSA): a box without `openssl` can't use an App login. The App's key is in the sealed store,
  as one line; the broker holds it in memory while it runs. Minting needs GitHub reachable: until a token is minted,
  the server's calls get HTTP 503 from the forwarder.

## Memory and time

The broker and its servers share the unit's 2 GB (`MemoryMax=2G`, `OOMPolicy=continue`); past it the kernel kills
the unit's largest process alone. **Every JSON the broker reads is weighed before it is read, by its values as well as
its characters** (J29 box BX-M1, BX-L1): a request or a server's line that isn't UTF-8 is refused before it is
counted (J30 G-M1, F-L3); a request past 65,536 values (each string, key, number and container) is refused on the
record (`trigpoint/unreadable_request`) and never read, and one under it waits for room in a 256 MB budget by its
weight; a server's line past 1,048,576 values is never read, the call it answers told why; a server's tool list, all
its pages, past 256 MB to read is refused. The backstop's check of an answer is linear in its size and copies at
most the answer's containers and the strings it changes. A request holds its place in the request budget for the
whole call, an ask's wait included, and gets no keep-alive while it waits for a place (J30 G-L3).

## Judging calls

- **Request ids across a restart.** The daemon keeps a check's verdict by its request id for half an hour; past it,
  or if its state was lost or it crashed between a row and its save, the same check asked again is judged as new
  (two rows, one call counted twice: one more, never one less). The broker reports a call it let run and never
  wrote as stopped once it starts again, within fifteen minutes.
- **Cross-repo reads it can't judge.** A read is judged at the repo it names, but GitHub keeps a repo's objects with
  its fork network's: a commit or ref only in another repo of the network can be read through `get_commit` or
  `get_file_contents` naming this repo (unconfirmed; the bench sends nothing to GitHub). `issue_read` returns the
  heading, state and link of a parent issue and of closing pull requests that may be in another repo;
  `pull_request_read` of a pull request from a fork returns the fork's commits, diff and files.
- **A fork's name.** `fork_repository` is judged at the repo it copies and at `github:ACCOUNT/REPO`; where that
  account holds another repo of that name, GitHub may name the fork `REPO-1`.
- **Billed Copilot reviews started by a repo's rulesets** are invisible to it: a pull request or push into such a
  repo is judged as the write it is, never as pay.
- **What a service returns can say anything to the agent.** What the agent then asks for is judged like any call.

## Servers and pins

- GitHub's server is served in part: the map serves 46 of its 151 tools (its default toolsets), and the agent is
  listed 44 of them (the two whose every call pays, `assign_copilot_to_issue` and `request_copilot_review`, aren't
  listed, and a call to one is refused, as DEPLOY says); the rest are hidden and refused.
  With a classic token its tool list depends on the network at start.
- Slack's connector pins the Python interpreter's file only, so a Python update stops its pin matching until the
  owner pins again. `pin` takes the config's `account` as the owner's word.
- A server whose tool list holds the stand-in it was given can't be pinned (`pin` refuses and says so).
- The wall holds only the users and units it names; one agent to a box in v0.
