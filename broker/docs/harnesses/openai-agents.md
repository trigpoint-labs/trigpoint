# Harness card: OpenAI Agents SDK

Tested on the bench (3 Dec 2026): `openai-agents` 0.26.2 with `mcp` 2.3.0, Python 3.13, in its own environment.
Run: `tests/test_harnesses.py` (`test_openai_agents_sdk`), driver `tests/harness_drivers/drive_openai_agents.py`.

## Config

The SDK's own streamable HTTP client, pointed at the broker on the loopback, with the agent's pass in a header:

```python
from agents import Agent, set_tracing_disabled
from agents.mcp import MCPServerStreamableHttp

set_tracing_disabled(True)                     # or OPENAI_AGENTS_DISABLE_TRACING=1 in the agent's unit

with open("/etc/trigpoint/agent/broker.pass") as f:
    bearer = f.read().strip()

trigpoint = MCPServerStreamableHttp(
    name="trigpoint",
    params={"url": "http://127.0.0.1:783/mcp",
            "headers": {"Authorization": "Bearer " + bearer},
            "timeout": 30,                     # connect and send
            "sse_read_timeout": 120},          # idle: above the broker's keep-alive (15 s)
    client_session_timeout_seconds=660,        # a whole call: above the broker's ask wait (600 s)
    cache_tools_list=True,
    max_retry_attempts=0,
    require_approval="never")                  # the owner's ask is the one approval

agent = Agent(name="...", mcp_servers=[trigpoint], ...)
async with trigpoint:
    ...
```

`783` is the broker's port as DEPLOY.md sets it up; on a box that uses another (783 is IANA's `spamd` port: DEPLOY.md
says how to change it), use that one here (J6 item 13). A pass revoked while a call waits on the owner, or after the
call was let run and before it is sent, stops that call: it doesn't run (J6 item 10); so does the harness hanging up
or cancelling it (J6 item 16).

## Pass

A headless pass: `trigpoint-broker pass grant --agent NAME --harness openai-agents --out FILE`, installed where the
agent's user reads it (DEPLOY.md). The SDK sends it as a static header, read once when the server object is made: a
new pass (every 30 days, or after a revoke) needs the agent restarted.

## Quirks

- **Timeouts.** `client_session_timeout_seconds` is the whole wait for one call and defaults to 5 s: an asked call
  waits up to ten minutes for the owner, so set it above 600 (660). `sse_read_timeout` is the idle limit; the broker
  sends a keep-alive every 15 s while a call waits (an SSE comment; the SDK sends no progress token), so anything
  above that is enough. On the bench the idle limit was 4 s and the owner answered after about 6 s: the call lasted.
- **Tracing off.** The SDK's tracing is on by default and sends each run's spans, tool inputs and results among them,
  to OpenAI's tracing service. Turn it off (`set_tracing_disabled(True)` or `OPENAI_AGENTS_DISABLE_TRACING=1`): tool
  results can be outside content, and the record is the daemon's.
- **Approvals off in the harness.** `require_approval="never"`: the daemon's tool list decides, and a tool the owner
  marked "ask every time" asks the owner through the daemon. An approval in the harness too would ask twice.
- **Retries.** `max_retry_attempts=0`: a transport error isn't retried behind the record's back (each call the broker
  takes is a row; a retry is another call).
- **Results.** A refusal is a tool result with `is_error` set (mcp 2.x's name; `isError` in 1.x) and the daemon's
  one-line reason as its text; the SDK hands that text to the model as the tool's output.

## What the bench run showed (BL10)

The broker lists 50 tools in v0 (44 GitHub, 6 Slack: GitHub's two Copilot tools whose every call pays aren't listed,
box test B2); the bench lists 60 (those, and the 10 hidden GitHub tools the bench serves for its own checks, as an
owner would who audited them; it listed 62 before B2), the hidden one never; `github__get_me` ran; a call off the list
(`github__merge_pull_request`) refused with the daemon's line and never reached the server; `github__delete_repository`
(marked ask) waited, the owner approved it once with the input shown, and it ran once. Rows: tool get_me ran, tool
merge_pull_request refused, tool delete_repository ask, and the owner's `call` approval row in the daemon log: the
same rows as every other harness.
