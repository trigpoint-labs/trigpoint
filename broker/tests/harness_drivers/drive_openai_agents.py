# SPDX-License-Identifier: Apache-2.0
"""The OpenAI Agents SDK's own MCP client (agents.mcp.MCPServerStreamableHttp) against the broker."""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from drivekit import args, done, text_of  # noqa: E402

from agents import set_tracing_disabled  # noqa: E402
from agents.mcp import MCPServerStreamableHttp  # noqa: E402

set_tracing_disabled(True)          # no tool inputs or results go to a tracing service


async def main():
    url, headers, plan = args()
    out = {"harness": "openai-agents", "calls": []}
    server = MCPServerStreamableHttp(
        params={"url": url, "headers": headers, "timeout": 30, "sse_read_timeout": plan["idle"]},
        client_session_timeout_seconds=plan["wait"], cache_tools_list=True, name="trigpoint",
        max_retry_attempts=0, require_approval="never")
    async with server:
        tools = await server.list_tools()
        out["tools"] = sorted(t.name for t in tools)
        for name, a in plan["calls"]:
            r = await server.call_tool(name, a)
            err = getattr(r, "is_error", None)                 # mcp 2.x's name; isError in 1.x
            if err is None:
                err = getattr(r, "isError", False)
            out["calls"].append({"name": name, "isError": bool(err), "text": text_of(r.content)})
    done(out)


asyncio.run(main())
