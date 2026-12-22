# SPDX-License-Identifier: Apache-2.0
"""Hermes Agent's own MCP client (tools.mcp_tool): the broker registered as an mcp_servers entry, its tools put in
Hermes's tool registry, and each call dispatched through that registry, as the agent loop does."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from drivekit import args, done  # noqa: E402


def main():
    url, headers, plan = args()
    from tools.mcp_tool import register_mcp_servers, shutdown_mcp_servers
    from tools.registry import registry
    out = {"harness": "hermes", "calls": []}
    names = register_mcp_servers({"trigpoint": {
        "url": url, "headers": headers, "timeout": plan["wait"], "connect_timeout": 30,
        "tools": {"resources": False, "prompts": False}}})
    out["tools"] = sorted(n[len("mcp__trigpoint__"):] for n in names if n.startswith("mcp__trigpoint__"))
    try:
        for name, a in plan["calls"]:
            r = registry.dispatch("mcp__trigpoint__" + name, a)
            text = r if isinstance(r, str) else json.dumps(r)
            try:
                j = json.loads(text)
            except ValueError:
                j = None
            err = isinstance(j, dict) and "error" in j
            out["calls"].append({"name": name, "isError": err, "text": text[:400]})
    finally:
        shutdown_mcp_servers()
    done(out)


main()
