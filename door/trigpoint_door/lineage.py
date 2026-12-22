# SPDX-License-Identifier: Apache-2.0
"""Lineage at the door: which conversation a call belongs to, how conversations relate, and who is calling.

Everything is worked out from what the door sees: the request's messages (as hashes), the path's lane, the
harness's own headers when it sends them, and the caller's address. Nothing here is trusted from the agent.

  conversation  The harness's session header if present (x-stack-session, x-claude-code-session-id).
                Otherwise a fingerprint of the first system block and the first user message.
  growth        The new message list starts with the last one seen: the normal case.
  branch        It shares a prefix, then differs before the old end: a fork (edit, regenerate, a review pasted in).
  rewrite       It keeps only the first message or two of a longer history: compaction. Without a session header a
                compacted history gets a new fingerprint, so a new conversation whose tail overlaps a recent one on
                the same lane is linked back to it, and the sensor's tree carries on.
  parent link   A sub-agent call is joined to its parent: by header (x-stack-parent, Claude Code's
                x-claude-code-parent-agent-id), else to the newest spawn call still waiting for its result.
  seat          The calling OS process ("p:<pid>:<start>", named by the root peer helper), or where that isn't in use
                a fingerprint of the caller (address, user agent, x-stack-body). One live seat per pass. A different
                seat while the first is live is a second seat. A process seat that has exited makes the next caller a
                move at once; otherwise a new seat is a move only after seat_idle_s of silence.
"""
import time
from collections import deque

from .wire_openai import sha

SPAWN_TOOLS = {"delegate_task", "Task", "Agent", "spawn_agent", "subagent", "run_subagent", "dispatch_agent"}
SESSION_HEADERS = ("x-stack-session", "x-claude-code-session-id")


def _from_header(tree, lane):
    """A tree named by the caller's header can't pose as a cron job's (SP11 F8); trees the door worked out itself (a
    pending spawn, a Claude Code parent it saw) are left as they are."""
    return "hdr_" + tree if tree.startswith("cron_") and tree != lane else tree


class Lineage:
    def __init__(self, seat_idle_s=1800, spawn_window_s=900, link_window_s=900):
        self.seat_idle_s = seat_idle_s
        self.spawn_window_s = spawn_window_s
        self.link_window_s = link_window_s
        self.convs = {}            # (agent, conv) -> {"h": [...], "lane", "tree", "sys0", "t"}
        self.alias = {}            # (agent, conv fingerprint) -> conv it continues
        self.seats = {}            # agent -> {"seat", "t"}
        self.spawns = {}           # agent -> deque of {"conv", "tree", "t", "id", "tool"}
        self.cc_trees = {}         # (agent, claude code agent id) -> tree
        self.count = {}            # agent -> entries added to convs, alias and cc_trees since the last recount (SP9 D5)

    def _added(self, agent, tbl, key):
        if key not in tbl:
            self.count[agent] = self.count.get(agent, 0) + 1

    def over(self, agent, bound):
        """True when this agent may be past its bound in any table. Cheap: a counter, not a walk."""
        return self.count.get(agent, 0) > bound

    def recount(self, agent):
        n = max(sum(1 for k in self.convs if k[0] == agent), sum(1 for k in self.alias if k[0] == agent),
                sum(1 for k in self.cc_trees if k[0] == agent))
        self.count[agent] = n

    # ------------------------------------------------------------------ seats
    @staticmethod
    def seat_of(peer, headers):
        ua = (headers.get("User-Agent") or "")[:200]
        body = (headers.get("x-stack-body") or "")[:64]
        return sha(f"{peer}|{ua}|{body}")[:16]

    def check_seat(self, agent, seat, t, alive=None):
        """None (same seat), "first", "moved" or "second".

        alive(seat) -> True / False / None. When the live seat is a process the door can check: gone means the new
        caller is a move at once; still running means a second seat, however long it has been quiet. When it can't be
        checked (None), the old rule applies: a move only after seat_idle_s of silence."""
        cur = self.seats.get(agent)
        if cur is None:
            self.seats[agent] = {"seat": seat, "t": t}
            return "first"
        if cur["seat"] == seat:
            cur["t"] = max(cur["t"], t)
            return None
        state = alive(cur["seat"]) if alive else None
        if state is False or (state is None and t - cur["t"] >= self.seat_idle_s):
            self.seats[agent] = {"seat": seat, "t": t}
            return "moved"
        return "second"

    def set_seat(self, agent, seat, t):
        self.seats[agent] = {"seat": seat, "t": t}

    # ------------------------------------------------------------------ conversations
    def conversation(self, agent, lane, headers, facts, t):
        """Returns (conv, events). events: list of (type, fields) for the log."""
        events = []
        hdr = next((headers.get(h) for h in SESSION_HEADERS if headers.get(h)), "")
        sys0 = (facts.get("sys_hashes") or [""])[0]
        hs = facts.get("msg_hashes") or []
        if hdr:
            conv = sha("hdr|" + hdr[:128])[:16]
        else:
            fp = sha(sys0 + "|" + facts.get("first_user_hash", ""))[:16]
            conv = self.alias.get((agent, fp), fp)
            if (agent, conv) not in self.convs and hs:
                # a new fingerprint: is it a compacted history of a recent conversation on this lane?
                tail = set(hs[-3:])
                best = None
                for (a, c), st in self.convs.items():
                    if a != agent or st["lane"] != lane or st["sys0"] != sys0 or t - st["t"] > self.link_window_s:
                        continue
                    if tail & set(st["h"]) and len(hs) < len(st["h"]):
                        if best is None or st["t"] > self.convs[(agent, best)]["t"]:
                            best = c
                if best is not None:
                    self._added(agent, self.alias, (agent, fp))
                    self.alias[(agent, fp)] = best
                    events.append(("rewrite", {"conv": best, "kept": 0, "was": len(self.convs[(agent, best)]["h"]),
                                               "now": len(hs), "how": "linked by tail"}))
                    conv = best
                    self.convs[(agent, conv)]["h"] = list(hs)
                    self.convs[(agent, conv)]["t"] = t
                    return conv, events
        st = self.convs.get((agent, conv))
        if st is None:
            self._added(agent, self.convs, (agent, conv))
            self.convs[(agent, conv)] = {"h": list(hs), "lane": lane, "tree": None, "sys0": sys0, "t": t}
            return conv, events
        prev = st["h"]
        k = 0
        for a, b in zip(prev, hs):
            if a != b:
                break
            k += 1
        if k < len(prev):
            if len(hs) < len(prev) and k <= 2:
                events.append(("rewrite", {"conv": conv, "kept": k, "was": len(prev), "now": len(hs), "how": "prefix"}))
            elif k == len(hs) and len(hs) < len(prev):
                events.append(("branch", {"conv": conv, "at": k, "was": len(prev), "now": len(hs), "how": "cut back"}))
            else:
                events.append(("branch", {"conv": conv, "at": k, "was": len(prev), "now": len(hs), "how": "fork"}))
        st["h"] = list(hs)
        st["t"] = t
        return conv, events

    # ------------------------------------------------------------------ parents
    def note_calls(self, agent, conv, tree, calls, t):
        for c in calls:
            if c.get("name") in SPAWN_TOOLS:
                self.spawns.setdefault(agent, deque(maxlen=256)).append(
                    {"conv": conv, "tree": tree, "t": t, "id": c.get("id"), "tool": c.get("name")})

    def note_results(self, agent, results):
        q = self.spawns.get(agent)
        if not q:
            return
        done = {r.get("id") for r in results}
        for s in list(q):
            if s["id"] in done:
                q.remove(s)

    def tree_for(self, agent, lane, conv, headers, t):
        """Returns (tree, link) where link is None or (how, parent tree)."""
        st = self.convs.get((agent, conv)) or {}
        if st.get("tree"):
            if headers.get("x-claude-code-agent-id"):
                k = (agent, headers["x-claude-code-agent-id"][:128])
                self._added(agent, self.cc_trees, k)
                self.cc_trees[k] = st["tree"]
            return st["tree"], None
        if lane.startswith("cron_"):
            tree, link = lane, None
        elif headers.get("x-stack-tree"):
            tree, link = _from_header(headers["x-stack-tree"][:64], lane), None
        else:
            cc_parent = headers.get("x-claude-code-parent-agent-id")
            cc_self = headers.get("x-claude-code-agent-id")
            if cc_parent:
                tree = self.cc_trees.get((agent, cc_parent[:128])) or ("cc:" + sha(cc_parent)[:12])
                link = ("header", tree)
            elif headers.get("x-stack-parent"):
                tree = _from_header(headers["x-stack-parent"][:64], lane)
                link = ("header", tree)
            elif lane == "sub":
                q = self.spawns.get(agent) or []
                fresh = [s for s in q if t - s["t"] <= self.spawn_window_s]
                if fresh:
                    tree = fresh[-1]["tree"]
                    link = ("pending spawn", tree)
                else:
                    tree, link = "sub", ("unlinked", "sub")
            else:
                tree, link = conv, None
            if cc_self:
                self._added(agent, self.cc_trees, (agent, cc_self[:128]))
                self.cc_trees[(agent, cc_self[:128])] = tree
        if st:
            st["tree"] = tree
        return tree, link
