# SPDX-License-Identifier: Apache-2.0
"""LangGraph with langchain-mcp-adapters: the adapters' MultiServerMCPClient lists the broker's tools as LangChain tools,
and LangGraph's own ToolNode runs each call, as a graph's tool step would after a model asked for it."""
import asyncio
import os
import sys
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from drivekit import args, done  # noqa: E402

from langchain_core.messages import AIMessage  # noqa: E402
from langchain_mcp_adapters.client import MultiServerMCPClient  # noqa: E402
from langgraph.graph import END, START, MessagesState, StateGraph  # noqa: E402
from langgraph.prebuilt import ToolNode  # noqa: E402


async def main():
    url, headers, plan = args()
    out = {"harness": "langgraph", "calls": []}
    client = MultiServerMCPClient({"trigpoint": {
        "transport": "streamable_http", "url": url, "headers": headers, "timeout": timedelta(seconds=30),
        "sse_read_timeout": timedelta(seconds=plan["idle"]),
        "session_kwargs": {"read_timeout_seconds": timedelta(seconds=plan["wait"])}}})
    tools = await client.get_tools()
    out["tools"] = sorted(t.name for t in tools)
    g = StateGraph(MessagesState)                    # a graph with only its tool step: the model's step left out
    g.add_node("tools", ToolNode(tools, handle_tool_errors=True))
    g.add_edge(START, "tools")
    g.add_edge("tools", END)
    graph = g.compile()
    for i, (name, a) in enumerate(plan["calls"]):
        msg = AIMessage(content="", tool_calls=[{"name": name, "args": a, "id": "call-%d" % i, "type": "tool_call"}])
        res = await graph.ainvoke({"messages": [msg]})
        tm = res["messages"][-1]
        text = tm.content if isinstance(tm.content, str) else " ".join(
            c.get("text", "") for c in tm.content if isinstance(c, dict))
        out["calls"].append({"name": name, "isError": tm.status == "error", "text": text[:400]})
    done(out)


asyncio.run(main())
