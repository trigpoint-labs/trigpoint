# SPDX-License-Identifier: Apache-2.0
"""What every harness driver shares: its arguments, and one line of JSON out. A driver connects its harness's own MCP
client to the broker, lists the tools and makes the plan's calls, in order, with no model: the session is driven
directly. argv: URL PASS_FILE PLAN_JSON. The plan: {"calls": [[name, args], ...], "idle": seconds the client waits
with nothing coming before it gives up, "wait": seconds a call may take in all (above the broker's ask wait)}."""
import json
import sys


def args():
    url, pass_file, plan = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
    with open(pass_file) as f:
        bearer = f.read().strip()
    return url, {"Authorization": "Bearer " + bearer}, plan


def text_of(content):
    out = []
    for c in content or []:
        t = getattr(c, "text", None) if not isinstance(c, dict) else c.get("text")
        if t:
            out.append(t)
    return "\n".join(out)[:400]


def done(out):
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
