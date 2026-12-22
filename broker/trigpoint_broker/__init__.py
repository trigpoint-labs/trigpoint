# SPDX-License-Identifier: Apache-2.0
"""The Trigpoint tool broker (the tool line): it holds the services' logins, runs their MCP servers itself, and asks
the daemon about every tool call the agent makes through it."""
import os
import sys

# the daemon's library (its envelope and signature code, which the broker reuses): installed, or a checkout named by
# TRIGPOINT_DAEMON
_daemon = os.environ.get("TRIGPOINT_DAEMON")
if _daemon and _daemon not in sys.path:
    sys.path.insert(0, _daemon)

__version__ = "0.1.0"
SERVER_NAME = "trigpoint"       # the broker's one MCP server, as the harness names it (the daemon's BROKER_SERVER)
