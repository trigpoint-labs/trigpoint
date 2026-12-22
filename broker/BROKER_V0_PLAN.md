# Trigpoint broker v0 (the tool line): plan fitted to the daemon as built (3 Dec 2026)

This replaces the held-call parts of an earlier broker spec (not in this repository). The maintainer's decision of 1 Dec
wins over that spec: approvals stay rare; the tool list is the signed `tools` block in the limits; calls on it run, calls off it are
refused and recorded and gathered into one proposal; "ask every time" is the owner's opt-in per tool and binds
`lock_row`; N3 is dropped. Where this plan and the daemon's code or DAEMON_SPEC_V01 differ, the code and the spec win.

## What the daemon already does (master b71f0c1)

- Judges every tool call: `POST /api/tools/check` on the agent's port with `tools.token` (HMAC-proved, answer MACed and
  signed with `answer.key`; the hook holds only `answer.pub`). Verdicts: ran / ask / refused / paused, the one-line reason,
  rows in the `calls` log (destinations as keyed digests), the run's tool limits, outside content, asks, the week's rest,
  proposals of refused calls. `trigpoint-daemon tool-check` is the client.
- The Claude Code hook (`harness-settings`) reads destinations from the call's input by field-name rules (D17). Amendment 8:
  tools that act where their input doesn't say are outside what the hook can see; "the broker's per-tool schemas are what
  close the gap".
- What it doesn't do: hold the services' credentials. Until the broker, the MCP servers run as the agent's user with their
  tokens readable by it, so the shell is denied and file tools are walled off from the agent's home (DEPLOY).

## What the broker adds (v0)

1. **Holds the logins.** A sealed login store under its own OS user (`trigpoint-tools`), one file per login, mode 0600,
   sealed with the daemon's envelope code under a store key only that user can read. Tokens are never in chat, a command
   line, a URL, a log line, the disc, the keeper, or anywhere the agent's user can read. Added by the owner from a hidden
   prompt (`trigpoint-daemon tools login add github`), on the owner's side.
2. **Runs the upstream servers itself,** as stdio children under its user, each started by an absolute path to a pinned
   binary (sha256), token in the child's environment only, reaching only the hosts in its map. GitHub first (GitHub's own
   MCP server release binary), Slack second (a small built-in connector, five tools).
3. **Serves one MCP server to the agent** on loopback (streamable HTTP, standard library), `127.0.0.1:7790`, with a pass:
   opaque 256-bit bearer, only its sha256 stored, one per agent and harness, 30 days, revocable. Headless passes first
   (every v0 harness takes a header); OAuth 2.1 sign-in later in v0 if a harness needs it.
4. **Knows each tool's own fields.** Per-server tool maps (shipped as data, pinned by hash): each tool's class, the argument
   paths that are its destinations (exact, from the schema: this closes Amendment 8's gap for mapped tools), `outside` for
   tools whose results are outside content, and `hide`. An unmapped tool counts as a write and names no place.
5. **Asks the daemon about every call** through the same `/api/tools/check` route (its own copy of `tools.token`, given by
   root), with the exact input, and does what the verdict says: runs it, waits for the owner's answer on an ask (as the
   hook does), or returns the one-line refusal or pause line as an `isError` result.
6. **Pins upstreams.** At start and on `tools/list_changed`, the binary hash and the `tools/list` answer's hash must match
   the pin; a mismatch refuses every call to that server, says why, and writes a row. Re-pinning is the owner's.
7. **The redactor.** Every response to the agent is scanned for each held secret (raw, base64, base64url, URL-encoded, its
   first 12 characters); a match is replaced and recorded. A backstop: the token never enters a reply path.
8. **Setup.** `harness-settings --broker` puts the broker in Claude Code's managed MCP file as the only server and leaves
   the hook off for it (one judgement per call, never two), or the hook keeps judging and the broker skips (the builder
   picks one and says why). DEPLOY gains the broker's user, unit, store, wall rows (agent's user reaches only 7790 of the
   broker; the broker's user reaches only its maps' hosts) and leak-test rows.

Not in v0: hosted agents, a public listener, wallets or pay tools (pay is never), AgentCore (later), call binding with the
model line (needs the door's `tool_request` feed; record mode first when it comes).

## Defaults taken from the spec's recommendations (the owner may change any)

Slack as a built-in connector (Q7); tool rows in the disc's existing logs (Q5); headless pass 30 days with a notice 3 days
before (Q11); AgentCore later (Q8); binding in record mode when the door feed exists (Q4). Q1, Q2, Q3, Q6, Q9, Q10 are
answered by the 1 Dec decision (no held calls by default; ask only where the owner marks it, as built).

## Pass lines (v0, fitted; pre-registered by hash in PREREG_BROKER_V0.md)

See PREREG_BROKER_V0.md.

## Build order

1. Core path: MCP server on loopback, pass check, tool map for GitHub, GitHub child via stdio from a pinned binary, every
   call judged by the daemon, results back; read-only GitHub end to end with Claude Code against a fake upstream on the
   bench (a real test org only when the owner makes one).
2. Login store, redactor, pins, the `tools` CLI twins (login add/remove, pass grant/revoke, pin, status), leak-test rows.
3. Slack connector, the other harness cards (Agents SDK, LangGraph, Strands, Hermes) on the bench.
4. Joint review with the daemon and the disc (blind, Opus), then the outside-model review the owner proposed.
