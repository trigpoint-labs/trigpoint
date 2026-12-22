# SPDX-License-Identifier: Apache-2.0
"""Strands Agents' own MCP client (strands.tools.mcp.MCPClient) against the broker, as an Agent would hold it."""
import os
import sys
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from drivekit import args, done, text_of  # noqa: E402

import httpx2  # noqa: E402
from mcp.client.streamable_http import streamable_http_client  # noqa: E402
from strands.tools.mcp import MCPClient  # noqa: E402


def main():
    url, headers, plan = args()
    out = {"harness": "strands", "calls": []}

    def transport():
        http = httpx2.AsyncClient(headers=headers, timeout=httpx2.Timeout(30, read=plan["idle"]))
        return streamable_http_client(url, http_client=http)
    client = MCPClient(transport, startup_timeout=30)
    with client:
        tools = client.list_tools_sync()
        out["tools"] = sorted(t.tool_name for t in tools)
        for i, (name, a) in enumerate(plan["calls"]):
            r = client.call_tool_sync("use-%d" % i, name, a, read_timeout_seconds=timedelta(seconds=plan["wait"]))
            out["calls"].append({"name": name, "isError": r["status"] == "error",
                                 "text": text_of(r.get("content"))})
    done(out)


main()
