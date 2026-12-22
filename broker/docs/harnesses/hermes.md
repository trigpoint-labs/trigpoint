# Harness card: Hermes Agent

Tested on the bench (3 Dec 2026): `hermes-agent` 0.19.0 with `mcp` 1.26.0 (the version its own `mcp` extra pins),
Python 3.13, in its own environment. Run: `tests/test_harnesses.py` (`test_hermes`), driver
`tests/harness_drivers/drive_hermes.py`: the broker registered as an `mcp_servers` entry, its tools put in Hermes's
tool registry, and each call dispatched through that registry as the agent loop does.

## Config

In the agent's `~/.hermes/config.yaml` (owned by root, or by a user other than the agent's, so the agent can't point
it elsewhere):

```yaml
mcp_servers:
  trigpoint:
    url: "http://127.0.0.1:783/mcp"
    headers:
      Authorization: "Bearer ${TRIGPOINT_BROKER_PASS}"
    timeout: 660              # a whole call: above the broker's ask wait (600 s)
    connect_timeout: 30
    tools:
      resources: false
      prompts: false
```

`TRIGPOINT_BROKER_PASS` is set in the agent's unit from the pass file (`EnvironmentFile=` of a root-owned file naming
it, readable by the agent's group), never written into the config itself.

`783` is the broker's port as DEPLOY.md sets it up; on a box that uses another (783 is IANA's `spamd` port: DEPLOY.md
says how to change it), use that one here (J6 item 13). A pass revoked while a call waits on the owner, or after the
call was let run and before it is sent, stops that call: it doesn't run (J6 item 10); so does the harness hanging up
or cancelling it (J6 item 16).

## Pass

A headless pass (`pass grant --harness hermes`), sent as a static header; Hermes reads it when it connects, so a new
pass takes a reconnect or a restart.

## Outside hosts (the allowlist)

Hermes's own connections to outside hosts (its tools, its platform gateways, a chain's RPC, a price feed) go through
the allowlist's egress proxy when the agent's unit reads `egress.env` (`HTTPS_PROXY=http://127.0.0.1:788` and its kin;
the daemon's README, "The allowlist"), and reach only the hosts the owner signed. Its model goes to the door
(`ANTHROPIC_BASE_URL`, or `OPENAI_BASE_URL` for an OpenAI-shaped provider, at the door's address), never through the
proxy: `NO_PROXY` keeps the loopback direct. `trigpoint-daemon allowlist import --hermes ~/.hermes` proposes the list
from its `config.yaml` and `.env`, with where each host came from.

- `TELEGRAM_PROXY` and `DISCORD_PROXY`, set, replace `HTTPS_PROXY` for those connections: leave them unset (the import
  says so when they are), or the wall drops those connections.
- A Telegram bot here uses long polling (Hermes's way with no `TELEGRAM_WEBHOOK_URL`): no connection from outside
  reaches the agent, so a webhook can't.
- A library that ignores the proxy variables (Python's `aiohttp` without `trust_env=True`) fails, and nothing leaves.

## Quirks

- **mcp 1.x only.** With mcp 2.x installed, Hermes 0.19 can't make its HTTP transport ("mcp.client.streamable_http is
  not available"). Install it as `pip install 'hermes-agent[mcp]'`, which pins mcp 1.26.0.
- **Timeouts.** `timeout` is the whole wait for one call (default 300 s): above 600 (660). Hermes pings the server
  every 180 s (`keepalive_interval`); the broker answers ping. The broker's keep-alives (every 15 s while a call waits)
  hold the stream open; on the bench, an idle limit of 4 s with the owner answering after about 6 s: the call lasted.
- **Names.** Hermes names the tools `mcp__trigpoint__<server>__<tool>`, as Claude Code does.
- **Preflight.** Hermes probes the URL's content type before connecting; the broker's answers pass it (no
  `skip_preflight` needed).
- **Tracing off.** Hermes's observability plugins (Langfuse among them) are opt-in: leave them off for the agent. Its
  own session logs stay in its home.
- **Approvals off in the harness.** Hermes's approvals are for dangerous terminal commands and for a server's
  elicitation requests; the broker sends none, and MCP calls run without one. The owner's ask through the daemon is the
  one approval.
- **Results.** Hermes hands the model `{"result": ...}` for a call that ran and `{"error": "<the daemon's line>"}` for a
  refusal. It also scans tool descriptions for planted instructions and logs what it finds; the broker shows only the
  descriptions the owner pinned.

## What the bench run showed (BL10)

The broker lists 50 tools in v0 (44 GitHub, 6 Slack: GitHub's two Copilot tools whose every call pays aren't listed,
box test B2); the bench lists 60 (those, and the 10 hidden GitHub tools the bench serves for its own checks, as an
owner would who audited them; it listed 62 before B2); `github__get_me` ran; `github__merge_pull_request` refused (`{"error": "refused: ..."}`) and never reached
the server; `github__delete_repository` asked, was approved once and ran once. The same rows as every other harness.
