# Harness card: Strands Agents

Tested on the bench (3 Dec 2026): `strands-agents` 1.68.0 with `mcp` 2.3.0, Python 3.13, in its own environment. Run:
`tests/test_harnesses.py` (`test_strands`), driver `tests/harness_drivers/drive_strands.py`.

## Config

```python
from datetime import timedelta
import httpx2
from mcp.client.streamable_http import streamable_http_client
from strands import Agent
from strands.tools.mcp import MCPClient

with open("/etc/trigpoint/agent/broker.pass") as f:
    bearer = f.read().strip()

def transport():
    http = httpx2.AsyncClient(headers={"Authorization": "Bearer " + bearer},
                              timeout=httpx2.Timeout(30, read=120))     # idle: above the keep-alive (15 s)
    return streamable_http_client("http://127.0.0.1:783/mcp", http_client=http)

trigpoint = MCPClient(transport, startup_timeout=30)
with trigpoint:
    agent = Agent(tools=trigpoint.list_tools_sync(), ...)
```

A call made directly: `trigpoint.call_tool_sync(id, name, args, read_timeout_seconds=timedelta(seconds=660))`.

`783` is the broker's port as DEPLOY.md sets it up; on a box that uses another (783 is IANA's `spamd` port: DEPLOY.md
says how to change it), use that one here (J6 item 13). A pass revoked while a call waits on the owner, or after the
call was let run and before it is sent, stops that call: it doesn't run (J6 item 10); so does the harness hanging up
or cancelling it (J6 item 16).

## Pass

A headless pass (`pass grant --harness strands`), sent as a header by the HTTP client the transport makes; a new pass
is read when the client is started again.

## Quirks

- **Timeouts.** The read timeout of the HTTP client is the idle limit (keep-alives come every 15 s while a call
  waits). A call's whole wait is `read_timeout_seconds` per call, or the session's: keep it above 600 s (660) for
  tools the owner may have marked "ask every time". On the bench, an idle limit of 4 s with the owner answering after
  about 6 s: the call lasted.
- **Tracing off.** Strands makes OpenTelemetry spans (tool inputs and results among them) and exports them only where
  an exporter is set up (`StrandsTelemetry().setup_otlp_exporter()`, or OTEL_ environment variables). Set none up for
  the agent, or set `OTEL_SDK_DISABLED=true`.
- **Approvals off in the harness.** No tool-approval hook or interrupt for the broker's tools: the owner's ask through
  the daemon is the one approval.
- **mcp 2.x.** With mcp 2.x the transport is `streamable_http_client(url, http_client=...)` (headers and timeouts on
  the httpx2 client); the older `streamablehttp_client(url, headers=...)` is mcp 1.x's.
- **Results.** A refusal comes back as a tool result with `status: "error"` and the daemon's line as its text.

## What the bench run showed (BL10)

The broker lists 50 tools in v0 (44 GitHub, 6 Slack: GitHub's two Copilot tools whose every call pays aren't listed,
box test B2); the bench lists 60 (those, and the 10 hidden GitHub tools the bench serves for its own checks, as an
owner would who audited them; it listed 62 before B2); `github__get_me` ran; `github__merge_pull_request` refused and never reached the server;
`github__delete_repository` asked, was approved once and ran once. The same rows as every other harness.
