# Harness card: LangGraph (langchain-mcp-adapters)

Tested on the bench (3 Dec 2026): `langgraph` 1.2.25, `langchain-mcp-adapters` 0.3.2 with `mcp` 1.30.0 (the adapters
pin mcp below 2), Python 3.13, in its own environment. Run: `tests/test_harnesses.py` (`test_langgraph`), driver
`tests/harness_drivers/drive_langgraph.py`: the adapters' client lists the tools, and LangGraph's own `ToolNode`, in a
graph, runs each call as the graph's tool step would after a model asked for it.

## Config

```python
from datetime import timedelta
from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.prebuilt import ToolNode

with open("/etc/trigpoint/agent/broker.pass") as f:
    bearer = f.read().strip()

client = MultiServerMCPClient({"trigpoint": {
    "transport": "streamable_http",
    "url": "http://127.0.0.1:783/mcp",
    "headers": {"Authorization": "Bearer " + bearer},
    "timeout": timedelta(seconds=30),
    "sse_read_timeout": timedelta(seconds=120),                            # idle: above the keep-alive (15 s)
    "session_kwargs": {"read_timeout_seconds": timedelta(seconds=660)}}})  # a whole call: above the ask wait
tools = await client.get_tools()
tool_node = ToolNode(tools, handle_tool_errors=True)
```

Leave LangSmith tracing off: no `LANGSMITH_TRACING` / `LANGCHAIN_TRACING_V2` in the agent's environment.

`783` is the broker's port as DEPLOY.md sets it up; on a box that uses another (783 is IANA's `spamd` port: DEPLOY.md
says how to change it), use that one here (J6 item 13). A pass revoked while a call waits on the owner, or after the
call was let run and before it is sent, stops that call: it doesn't run (J6 item 10); so does the harness hanging up
or cancelling it (J6 item 16).

## Pass

A headless pass (`pass grant --harness langgraph`), sent as a static header. `get_tools()` without a session opens a
new MCP session for each call, so a new pass is picked up only when the client is made again.

## Quirks

- **Timeouts.** `session_kwargs.read_timeout_seconds` is the whole wait for one call: above 600 s (660). The idle
  limit is `sse_read_timeout`; keep-alives come every 15 s while a call waits. On the bench, an idle limit of 4 s with
  the owner answering after about 6 s: the call lasted.
- **Tracing off.** LangSmith, when switched on by its environment variables, sends tool inputs and results to its
  service. Keep it off for the agent.
- **Approvals off in the harness.** No `interrupt_before=["tools"]` (or a human-in-the-loop step) for the broker's
  tools: the owner's ask through the daemon is the one approval.
- **A session per call.** Tools from `get_tools()` open a session for each call (initialize, call, close). The broker
  keeps no session, so this costs a round trip and nothing else. To keep one open, use `client.session("trigpoint")`
  and `load_mcp_tools(session)`.
- **Results.** A refusal (`isError`) becomes a `ToolMessage` with `status="error"` and the daemon's line as its
  content (with `handle_tool_errors=True`; without it, `ToolNode` raises).
- **ToolNode needs a graph.** In this version `ToolNode.ainvoke` outside a graph fails asking for its runtime config:
  run it as a node of a `StateGraph`, as an agent does.

## What the bench run showed (BL10)

The broker lists 50 tools in v0 (44 GitHub, 6 Slack: GitHub's two Copilot tools whose every call pays aren't listed,
box test B2); the bench lists 60 (those, and the 10 hidden GitHub tools the bench serves for its own checks, as an
owner would who audited them; it listed 62 before B2); `github__get_me` ran; `github__merge_pull_request` refused (ToolMessage status error, the daemon's line) and
never reached the server; `github__delete_repository` asked, was approved once and ran once. The same rows as every
other harness.
