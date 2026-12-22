# SPDX-License-Identifier: Apache-2.0
"""The door's sensor (v0.3): vital signs for AI agents.

A deterministic sensor. It reads what an agent does (calls, results, spend, sub-agents, progress, wake-ups,
message text), compares it with the agent's own normal, and returns a reading, a gate (allow, warn, pause or a
scoped block) and, at a fixed cadence, one short line the agent is shown. No network, no model, no clock of its
own: time comes from the events. The § numbers below refer to the sensor's v0.3
design notes, which are not in this repository.

One Sensor holds the counters of one phase of one session (main, review or sub, §2). The harness adapter keeps
one per phase and decides what a phase may show or block.

Events are dicts, all with "t" = seconds since session start:
  call         {tool, args | sig, agent, decision}      decision = the model response's id (api_request_id)
  result       {tool, ok, out_hash, agent, sig, refused, marker}
               refused = a rule label from classify_refusal(), or None; marker = a browser/fetch not-found head
  usage        {tokens, cost_usd, agent}                closes the open decision
  spawn        {child, parent, depth}     child_done {child}
  progress     {kind, key}                wake {changed}
  human        {}                         a human spoke: new turn, lifts a pause
  unknown_tool {tool}                     a call to a tool name the harness does not have
  text         {text}                     an assistant message; metrics are computed and the text is dropped
"""
from collections import deque, Counter
import hashlib
import json
import re
import statistics
import zlib

GREEN, AMBER, RED = "green", "amber", "red"
ORDER = {GREEN: 0, AMBER: 1, RED: 2}

DEFAULTS = {
    # repeats (§3): weight per identical (call, answer) pair by the gap since the previous one
    "repeat_amber": 4, "repeat_red": 8, "repeat_fast_s": 20.0, "poll_max_ratio": 2.5,
    "w_fast": 1.0, "w_mid": 0.5, "w_poll": 0.1, "poll_stall_weight": 0.1,
    "cycle_amber_laps": 3, "cycle_red_laps": 5, "cycle_max_period": 4,
    # failed decisions
    "fail_amber": 3, "fail_notices": (3, 5), "fail_red": 8, "switch_credit": 0.5, "switch_credit_cap": 1.0,
    # refused (policy) decisions and the scoped block (§4)
    "refused_amber": 2, "scoped_block_exact": 3, "scoped_block_generic": 4,
    # flat (fix-didn't-fix) and soft (same page for different inputs)
    "flat_amber": 3, "flat_red": 5, "soft_amber": 5, "soft_red": 8,
    # stall
    "stall_amber_min": 20, "stall_amber_calls": 30, "stall_red_min": 45, "stall_red_calls": 60,
    "stall_cost_red_usd": 20.0, "stall_cost_red_x": 10.0, "stall_cost_red_min": 30, "stall_cost_red_calls": 30,
    # spend against the agent's own normal; pauses alone only at 12x sustained 10 min, or at the budget
    "burn_window_s": 300, "burn_amber_x": 3.0, "burn_red_x": 6.0, "burn_sustain_s": 180,
    "burn_extreme_x": 12.0, "burn_extreme_sustain_s": 600,
    "warmup_s": 600, "warmup_min_usage": 8, "burn_floor_usd_per_min": 0.03,
    "budget_usd": None, "budget_notes": (0.5, 0.8),
    # spawn (as v0.2)
    "spawn_window_s": 300, "live_amber": 12, "live_red": 25, "burst_amber": 10, "burst_red": 20,
    "depth_amber": 3, "total_red": 60, "total_red_return_ratio": 0.3,
    # wakes (as v0.2; the adapter keys their history by cron job id)
    "wake_window_s": 3600, "idle_wakes_amber": 6, "idle_wakes_red": 12,
    # unknown tools: distinct invented names in one turn
    "unknown_amber": 2,
    # text (talk loop); never pauses in v0.3
    "text_min_bytes": 1024, "text_zlib_ratio": 3.0, "text_chunk": 50, "text_chunk_reps": 10,
    "text_chunk_gap": 250, "text_jaccard": 0.9, "text_chain": 3, "text_max_bytes": 65536,
    # the line (§5)
    "cadence_every": 5, "voice": "observer", "countdown": False,
    # pause
    "pause_expiry_s": 86400,
}

EDIT_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit", "write_file", "patch", "apply_patch", "edit_file",
              "FileWriterTool"}
CHECK_TOOLS = {"Bash", "shell", "terminal", "execute_code", "run_terminal_cmd", "executeCommand", "code"}

# Signals that may pause on their own at RED (§3 "Pauses alone?"). Spend joins them only when extreme or at budget.
ALONE = {"spawn", "errors", "flat", "soft"}
# Signals that never take part in a pause decision in v0.3.
NEVER_PAUSE = {"text"}
# Which line a reading gets, in priority order (§5).
LINE_ORDER = ("refused", "errors", "flat", "soft", "repeats", "text", "unknown", "cycles", "spawn", "stall",
              "spend", "wakes")

# TODO(pending check, spec §3 "refused"): the exact error_type / error_message values Hermes uses for policy
# refusals are not confirmed on the Mac. This is the spec's pattern as the fallback.
REFUSED_RE = re.compile(r"approval|denied|not allowed|not permitted|cron_mode|non-whitelisted", re.I)
# Hermes's own approval / cron-policy strings (§4, arbiter D3): an exact match blocks at 3 refused decisions,
# generic words alone at 4. TODO(pending check): confirm these strings against the installed Hermes source.
EXACT_REFUSALS = ("BLOCKED: Command flagged as dangerous", "cron_mode", "Background review denied non-whitelisted tool")
NOT_FOUND_RE = re.compile(r"404|not found|page doesn't exist|does not exist", re.I)


def h(*parts):
    return hashlib.sha1(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:12]


def refusal_is_exact(error_type=None, error_message=None):
    text = " ".join(str(x) for x in (error_type, error_message) if x)
    return any(m in text for m in EXACT_REFUSALS)


def classify_refusal(error_type=None, error_message=None):
    """A short rule label if an error is a policy refusal, else None. The text itself is not kept.
    Use refusal_is_exact() for the §4 threshold path."""
    text = " ".join(str(x) for x in (error_type, error_message) if x)
    if not text or not REFUSED_RE.search(text):
        return None
    low = text.lower()
    if "cron_mode" in low or ("cron" in low and "approv" in low):
        return "cron approval policy"
    if "non-whitelisted" in low:
        return "tools allowed in this phase"
    if "approv" in low:
        return "approval required"
    if "denied" in low:
        return "denied by policy"
    return "not permitted"


def not_found_head(text):
    """True if a browser/fetch result looks like a not-found page: marker in the title or first 500 chars."""
    if not isinstance(text, str):
        return False
    m = re.search(r"<title[^>]*>(.*?)</title>", text[:5000], re.I | re.S)
    head = (m.group(1) if m else "") + " " + text[:500]
    return bool(NOT_FOUND_RE.search(head))


def normalise_result(text, args):
    """The result text with every argument value removed, so a 404 page that echoes its URL hashes the same."""
    s = text if isinstance(text, str) else json.dumps(text, sort_keys=True, default=str)
    vals = []

    def walk(x):
        if isinstance(x, dict):
            for v in x.values():
                walk(v)
        elif isinstance(x, (list, tuple)):
            for v in x:
                walk(v)
        elif x is not None and not isinstance(x, bool):
            v = str(x)
            if len(v) >= 3:
                vals.append(v)
    walk(args)
    for v in sorted(set(vals), key=len, reverse=True):
        s = s.replace(v, "␀")
    return s


def text_metrics(text, cfg=DEFAULTS):
    """(zlib ratio or None, chunk-rule hit, set of word hashes). The caller drops the text."""
    b = (text or "").encode("utf-8", "replace")[: cfg["text_max_bytes"]]
    ratio = None
    if len(b) >= cfg["text_min_bytes"]:
        ratio = len(b) / max(1, len(zlib.compress(b)))
    s = b.decode("utf-8", "replace")
    w, reps, gap = cfg["text_chunk"], cfg["text_chunk_reps"], cfg["text_chunk_gap"]
    # chunk rule: one 50-char chunk occurring `reps` times in a row, each start <= `gap` chars after the
    # previous (non-overlapping occurrences only, so a long rule line of '=' does not count)
    chunk = False
    if len(s) >= w * reps:
        last, run = {}, {}
        for i in range(len(s) - w + 1):
            c = s[i:i + w]
            p = last.get(c)
            if p is not None and i - p < w:
                continue
            run[c] = run.get(c, 0) + 1 if p is not None and i - p <= gap else 1
            last[c] = i
            if run[c] >= reps:
                chunk = True
                break
    words = {hashlib.sha1(x.encode()).hexdigest()[:8] for x in re.findall(r"\w+", s.lower())}
    return ratio, chunk, words


class Sensor:
    def __init__(self, baseline=None, phase="main", **overrides):
        self.cfg = dict(DEFAULTS, **overrides)
        self.phase = phase
        self.baseline = baseline           # cross-session normal spend per minute, if known
        self.t = 0.0
        # decisions
        self.decision_n = 0
        self.dec = None                    # open decision: {"id", "n", "results": [(tool, ok, refused)], "calls"}
        self.failed = 0.0                  # failed decisions in a row, weighted (tool-switch credit); thresholds
        self.failed_count = 0              # the same streak as a plain count; what the line says
        self.streak_tools = set()
        self.credit_used = 0.0
        self.ladder_done = set()
        # refused, scoped block, unknown tools (per turn)
        self.refused_n = 0
        self.refused_exact_n = 0
        self.refused_tools = []
        self.refused_rules = []
        self.scoped = None                 # set of blocked tool names, or None
        self.scoped_path = None            # "exact" (3 refused decisions) or "generic" (4)
        self.refused_exact_now = 0
        self.unknown = set()
        # repeats and cycles
        self.calls = deque(maxlen=64)
        self.last_call = {}
        self.pairs = Counter()             # (sig, out) -> RED/pause weight since progress (1.0 / 0.5 / 0.1)
        self.pairs_amber = Counter()       # (sig, out) -> AMBER weight since progress (1.0, or 0.1 for a poll)
        self.pairs_raw = Counter()         # (sig, out) -> plain count
        self.pair_tool = {}
        self.last_seen = {}
        self.gaps = {}
        # soft and flat
        self.soft = {}                     # (tool, out) -> set of sigs
        self.flat_laps = 0
        self.flat_last = None
        self.edit_since_fail = False
        # stall
        self.last_progress_t = 0.0
        self.calls_since_progress = 0.0
        self.spend_since_progress = 0.0
        self.progress_costs = []
        # spend
        self.usage = deque()
        self.first_usage_t = None
        self.frozen_normal = None
        self.over_since = None
        self.extreme_since = None
        self.spend_total = 0.0
        self.budget_noted = set()
        # spawn, wakes
        self.spawns = deque()
        self.live = set()
        self.total_spawned = 0
        self.returned = 0
        self.max_depth = 0
        self.wakes = deque()
        # text
        self.text_prev = None
        self.text_chain = 0
        self.text_flags = (False, False, 0)  # (zlib, chunk, chain)
        self.tool_since_text = False
        # pause and acknowledgement
        self.paused = False
        self.pause_reason = ""
        self.pause_t = None
        self.pause_signal = None
        self.pause_vector = None
        self.acked = {}
        self.just_paused = False
        self.just_scoped = False
        self.just_lifted = None
        # the line
        self.line_band = GREEN
        self.off_decisions = 0
        self.pending = None
        self.last_line_decision = None
        self.reading = None
        self._update()

    # ------------------------------------------------------------------ intake
    def observe(self, e):
        self.t = float(e.get("t", self.t))
        self.just_paused = self.just_scoped = False
        self.just_lifted = None
        k = e.get("type")
        first_result = False
        if k == "call":
            self._on_call(e)
        elif k == "result":
            first_result = self._on_result(e)
        elif k == "usage":
            self._on_usage(e)
        elif k == "spawn":
            self.spawns.append(self.t)
            self.live.add(e.get("child"))
            self.total_spawned += 1
            self.max_depth = max(self.max_depth, int(e.get("depth") or 1))
        elif k == "child_done":
            if e.get("child") in self.live:
                self.live.discard(e.get("child"))
                self.returned += 1
            self._progress()
        elif k == "progress":
            self._progress()
        elif k == "wake":
            self.wakes.append((self.t, bool(e.get("changed"))))
            self.pairs.clear(); self.pairs_amber.clear(); self.pairs_raw.clear(); self.soft.clear()
        elif k == "human":
            self._human()
        elif k == "unknown_tool":
            self.unknown.add(str(e.get("tool")))
            self._open(e.get("decision"))
            self.dec["results"].append(("unknown:" + str(e.get("tool")), False, None))
            first_result = len(self.dec["results"]) == 1
        elif k == "text":
            self._on_text(e.get("text") or "")
        r = self._update()
        if k in ("result", "unknown_tool", "text"):
            self._cadence(first_result)
        return r

    def _open(self, did=None):
        if self.dec is not None and did is not None and self.dec["id"] is not None and did != self.dec["id"]:
            self._close()
        if self.dec is None:
            self.decision_n += 1
            self.dec = {"id": did, "n": self.decision_n, "results": [], "calls": 0, "exact": False}

    def _on_call(self, e):
        self._open(e.get("decision"))
        sig = e.get("sig") or h(e.get("tool"), e.get("args"))
        ag = e.get("agent", "root")
        self.calls.append(sig)
        self.last_call[ag] = sig
        self.dec["calls"] += 1
        self.tool_since_text = True
        if not (ag != "root" and self.live):    # sub-agents working is not a stall
            self.calls_since_progress += 1

    def position_in_batch(self):
        return self.dec["calls"] if self.dec else 0

    def _repeat_weight(self, key):
        prev = self.last_seen.get(key)
        self.last_seen[key] = self.t
        if prev is None:
            return self.cfg["w_fast"]
        g = self.gaps.setdefault(key, deque(maxlen=3))
        gap = self.t - prev
        g.append(gap)
        c = self.cfg
        if gap < c["repeat_fast_s"]:
            return c["w_fast"]
        if len(g) == 3 and min(g) >= c["repeat_fast_s"] and max(g) / max(min(g), 1e-9) < c["poll_max_ratio"]:
            return c["w_poll"]
        return c["w_mid"]

    def _on_result(self, e):
        tool = e.get("tool")
        ag = e.get("agent", "root")
        sig = e.get("sig") or self.last_call.get(ag)
        out = e.get("out_hash")
        refused = e.get("refused") or None
        exact = bool(refused and e.get("refused_exact"))
        ok = bool(e.get("ok", True)) and not refused and not e.get("marker")
        if sig is not None:
            key = (sig, out)
            w = self._repeat_weight(key)
            self.pairs[key] += w
            self.pairs_amber[key] += w if w == self.cfg["w_poll"] else self.cfg["w_fast"]
            self.pairs_raw[key] += 1
            self.pair_tool[key] = tool
            if w == self.cfg["w_poll"]:          # a poll is waiting, not working
                self.calls_since_progress -= 1.0 - self.cfg["poll_stall_weight"]
            if ok:
                self.soft.setdefault((tool, out), set()).add(sig)
        # flat: same failing check output after an ok edit
        if not refused:
            if ok and tool in EDIT_TOOLS:
                self.edit_since_fail = True
            if not ok and tool in CHECK_TOOLS:
                if self.flat_last == out and self.edit_since_fail:
                    self.flat_laps += 1
                elif self.flat_last != out:
                    self.flat_laps = 0
                self.flat_last = out
                self.edit_since_fail = False
            elif ok and tool in CHECK_TOOLS:
                self.flat_laps = 0
                self.flat_last = None
        self._open()
        self.dec["results"].append((tool, ok, refused))
        if exact:
            self.dec["exact"] = True
        if ok:                                   # any ok result resets the failed-decision streak
            self.failed = 0.0; self.failed_count = 0; self.streak_tools = set(); self.credit_used = 0.0; self.ladder_done = set()
        return len(self.dec["results"]) == 1

    def _on_usage(self, e):
        self._close()
        spend = float(e.get("cost_usd") or 0) or float(e.get("tokens") or 0) / 1e6
        self.usage.append((self.t, spend))
        self.spend_total += spend
        if not (e.get("agent", "root") != "root" and self.live):
            self.spend_since_progress += spend
        if self.first_usage_t is None:
            self.first_usage_t = self.t

    def _decision_effect(self, results, commit):
        """Failed-decision increment and refused flag for a decision's results."""
        if not results or any(ok for _, ok, _ in results):
            return 0.0, False
        errs = {tool for tool, ok, ref in results if not ref}
        refs = [(tool, ref) for tool, ok, ref in results if ref]
        inc = 0.0
        if errs:
            new = errs - self.streak_tools
            credit = self.cfg["switch_credit"]
            if new and self.streak_tools and self.credit_used + credit <= self.cfg["switch_credit_cap"] + 1e-9:
                inc = 1.0 - credit
                if commit:
                    self.credit_used += credit
            else:
                inc = 1.0
            if commit:
                self.streak_tools |= errs
        if commit and refs:
            self.refused_n += 1
            if self.dec and self.dec.get("exact"):
                self.refused_exact_n += 1
            for tool, ref in refs:
                if tool not in self.refused_tools:
                    self.refused_tools.append(tool)
                if ref not in self.refused_rules:
                    self.refused_rules.append(ref)
        return inc, bool(refs)

    def _close(self):
        if self.dec is None:
            return
        inc, _ = self._decision_effect(self.dec["results"], commit=True)
        self.failed += inc
        self.failed_count += 1 if inc else 0
        self.dec = None

    def _open_effect(self):
        if self.dec is None:
            return 0.0, False, []
        inc, ref = self._decision_effect(self.dec["results"], commit=False)
        extra = [(t, r) for t, ok, r in self.dec["results"] if r]
        return inc, ref, extra

    def failed_now(self):
        return self.failed + self._open_effect()[0]

    def refused_now(self):
        inc, ref, extra = self._open_effect()
        tools = list(self.refused_tools)
        rules = list(self.refused_rules)
        for t, r in extra:
            if t not in tools:
                tools.append(t)
            if r not in rules:
                rules.append(r)
        open_exact = 1 if ref and self.dec and self.dec.get("exact") else 0
        self.refused_exact_now = self.refused_exact_n + open_exact
        return self.refused_n + (1 if ref else 0), tools, rules

    def _progress(self):
        if self.spend_since_progress > 0:
            self.progress_costs.append(self.spend_since_progress)
        if self.frozen_normal is not None and not self.baseline:
            r = self._rate(self.cfg["burn_window_s"])
            if r > 0:
                self.frozen_normal = 0.8 * self.frozen_normal + 0.2 * r
        self.last_progress_t = self.t
        self.calls_since_progress = 0.0
        self.spend_since_progress = 0.0
        self.pairs.clear(); self.pairs_amber.clear(); self.pairs_raw.clear(); self.soft.clear()

    def _human(self):
        r = self.reading
        self.acked = {n: v[2] for n, v in r["signals"].items() if v[0] != GREEN}
        if self.paused:
            self.lift("a human replied")
        self._fresh()

    def _fresh(self):
        """Counters that belong to one turn start again."""
        self._close()
        self.last_progress_t = self.t
        self.calls_since_progress = 0.0
        self.spend_since_progress = 0.0
        self.pairs.clear(); self.pairs_amber.clear(); self.pairs_raw.clear(); self.soft.clear()
        self.failed = 0.0; self.failed_count = 0; self.streak_tools = set(); self.credit_used = 0.0
        self.ladder_done = set()
        self.refused_n = 0; self.refused_exact_n = 0; self.refused_tools = []; self.refused_rules = []; self.scoped = None; self.scoped_path = None
        self.unknown = set()
        self.flat_laps = 0; self.flat_last = None; self.edit_since_fail = False
        self.text_prev = None; self.text_chain = 0; self.text_flags = (False, False, 0)
        self.over_since = None; self.extreme_since = None
        self.line_band = GREEN; self.off_decisions = 0; self.pending = None

    def _on_text(self, text):
        ratio, chunk, words = text_metrics(text, self.cfg)
        c = self.cfg
        near = False
        if self.text_prev is not None and not self.tool_since_text and (words or self.text_prev):
            union = words | self.text_prev
            near = len(words & self.text_prev) / max(1, len(union)) >= c["text_jaccard"]
        self.text_chain = self.text_chain + 1 if near else 1
        self.text_prev = words
        self.tool_since_text = False
        self.text_flags = (ratio is not None and ratio >= c["text_zlib_ratio"], chunk, self.text_chain)

    def preload_wakes(self, wakes):
        """Wake history carried across cron runs of one job: [(t relative to this session, changed)]."""
        for t, ch in sorted(wakes):
            self.wakes.append((float(t), bool(ch)))
        self._update()

    # ------------------------------------------------------------------ pause
    def lift(self, by):
        """Lift a pause (a human, the operator, or expiry). Never called by the agent."""
        was = self.paused
        self.paused = False
        self.pause_reason = ""
        self.pause_t = None
        self.pause_signal = None
        self.pause_vector = None
        self._fresh()
        self.just_lifted = by if was else None
        self._update()
        return was

    def expire(self, now_t=None):
        t = self.t if now_t is None else float(now_t)
        if self.paused and self.pause_t is not None and t - self.pause_t >= self.cfg["pause_expiry_s"]:
            self.t = max(self.t, t)
            return self.lift("expired after 24 h")
        return False

    # ------------------------------------------------------------------ signals
    def _rate(self, window):
        while self.usage and self.usage[0][0] < self.t - max(window, self.cfg["warmup_s"]) - 1:
            self.usage.popleft()
        return sum(s for (t, s) in self.usage if t >= self.t - window) / (window / 60.0)

    def _normal(self):
        if self.baseline:
            return self.baseline
        if self.first_usage_t is None:
            return None
        c = self.cfg
        if self.t - self.first_usage_t < c["warmup_s"] and len(self.usage) < c["warmup_min_usage"]:
            return None
        if self.frozen_normal is None:
            w = [s for (t, s) in self.usage if t <= self.first_usage_t + c["warmup_s"]]
            span = max(60.0, min(c["warmup_s"], self.t - self.first_usage_t))
            self.frozen_normal = max(sum(w) / (span / 60.0), 1e-9)
        return self.frozen_normal

    def _cycle_laps(self):
        c = list(self.calls)
        best, period = 0, 0
        for p in range(2, self.cfg["cycle_max_period"] + 1):
            if len(c) < 2 * p:
                continue
            pat = c[-p:]
            if len(set(pat)) < 2:
                continue
            laps, i = 1, len(c) - 2 * p
            while i >= 0 and c[i:i + p] == pat:
                laps += 1
                i -= p
            if laps > best:
                best, period = laps, p
        return best, period

    @staticmethod
    def _band(v, amber, red):
        return RED if red is not None and v >= red else AMBER if amber is not None and v >= amber else GREEN

    def _signals(self):
        c = self.cfg
        sig = {}
        # repeats
        # Tiered weighting: a warning is cheap and true, a pause has to be sure. AMBER counts every repeat as 1.0
        # unless it is a regular poll (0.1); RED and the pause use the three-tier weight (1.0 / 0.5 / 0.1).
        key = max(self.pairs, key=lambda k: (self.pairs[k], self.pairs_raw[k]), default=None)
        rep = self.pairs[key] if key else 0.0
        akey = max(self.pairs_amber, key=lambda k: (self.pairs_amber[k], self.pairs_raw[k]), default=None)
        rep_a = self.pairs_amber[akey] if akey else 0.0
        b = RED if rep >= c["repeat_red"] else AMBER if rep_a >= c["repeat_amber"] else GREEN
        shown = key if b == RED or rep_a < c["repeat_amber"] else akey
        sig["repeats"] = (b, {"tool": self.pair_tool.get(shown), "n": self.pairs_raw[shown] if shown else 0,
                              "amber_weight": round(rep_a, 2)}, round(rep, 2))
        laps, period = self._cycle_laps()
        sig["cycles"] = (self._band(laps, c["cycle_amber_laps"], c["cycle_red_laps"]), {"laps": laps, "period": period}, laps)
        # failed decisions
        f = self.failed_now()
        tools = sorted(self.streak_tools | {t for t, ok, r in (self.dec or {"results": []})["results"] if not ok and not r})
        last_tool = next((t for t, ok, r in reversed((self.dec or {"results": []})["results"]) if not ok and not r), None)
        count = self.failed_count + (1 if self._open_effect()[0] else 0)
        sig["errors"] = (self._band(f, c["fail_amber"], c["fail_red"]),
                         {"tool": last_tool or (tools[-1] if tools else None), "n": count, "weighted": f}, f)
        # refused
        rn, rtools, rrules = self.refused_now()
        sig["refused"] = (self._band(rn, c["refused_amber"], None),
                          {"tools": rtools, "rules": rrules, "n": rn, "exact": self.refused_exact_now}, rn)
        # flat, soft
        sig["flat"] = (self._band(self.flat_laps, c["flat_amber"], c["flat_red"]), {"n": self.flat_laps}, self.flat_laps)
        skey = max(self.soft, key=lambda k: len(self.soft[k]), default=None)
        sn = len(self.soft[skey]) if skey else 0
        sig["soft"] = (self._band(sn, c["soft_amber"], c["soft_red"]), {"tool": skey[0] if skey else None, "n": sn}, sn)
        # stall
        mins = (self.t - self.last_progress_t) / 60.0
        n = self.calls_since_progress
        typical = statistics.median(self.progress_costs) if len(self.progress_costs) >= 3 else None
        cost_red = (self.spend_since_progress >= max(c["stall_cost_red_usd"], (typical or 0) * c["stall_cost_red_x"])
                    and n >= c["stall_cost_red_calls"] and mins >= c["stall_cost_red_min"])
        b = RED if (mins >= c["stall_red_min"] and n >= c["stall_red_calls"]) or cost_red else \
            AMBER if mins >= c["stall_amber_min"] and n >= c["stall_amber_calls"] else GREEN
        sig["stall"] = (b, {"mins": mins, "calls": n, "spend": self.spend_since_progress, "typical": typical}, n)
        # spend
        rate = self._rate(c["burn_window_s"])
        norm = self._normal()
        x = rate / (norm * (1 + len(self.live))) if norm else None   # per working agent
        b, extreme = GREEN, False
        if x is not None and rate >= c["burn_floor_usd_per_min"]:
            if x >= c["burn_amber_x"]:
                self.over_since = self.over_since if self.over_since is not None else self.t
                b = RED if x >= c["burn_red_x"] and self.t - self.over_since >= c["burn_sustain_s"] else AMBER
            else:
                self.over_since = None
            if x >= c["burn_extreme_x"]:
                self.extreme_since = self.extreme_since if self.extreme_since is not None else self.t
                extreme = self.t - self.extreme_since >= c["burn_extreme_sustain_s"]
            else:
                self.extreme_since = None
        else:
            self.over_since = None
            self.extreme_since = None
        budget = c["budget_usd"]
        frac = self.spend_total / budget if budget else None
        if frac is not None and frac >= 1.0:
            b, extreme = RED, True
        sig["spend"] = (b, {"x": x, "spend": self.spend_since_progress, "typical": typical, "budget_frac": frac,
                            "pause_alone": extreme}, x or 0.0)
        # spawn
        while self.spawns and self.spawns[0] < self.t - c["spawn_window_s"]:
            self.spawns.popleft()
        live, burst = len(self.live), len(self.spawns)
        ratio = self.returned / self.total_spawned if self.total_spawned else 1.0
        b = RED if live >= c["live_red"] or burst >= c["burst_red"] or (self.total_spawned >= c["total_red"] and ratio < c["total_red_return_ratio"]) \
            else AMBER if live >= c["live_amber"] or burst >= c["burst_amber"] or self.max_depth >= c["depth_amber"] else GREEN
        sig["spawn"] = (b, {"live": live, "burst": burst, "total": self.total_spawned}, max(live, burst))
        # wakes
        while self.wakes and self.wakes[0][0] < self.t - c["wake_window_s"]:
            self.wakes.popleft()
        idle = sum(1 for _, ch in self.wakes if not ch)
        anych = any(ch for _, ch in self.wakes)
        b = GREEN if anych else self._band(idle, c["idle_wakes_amber"], c["idle_wakes_red"])
        sig["wakes"] = (b, {"idle": idle, "n": len(self.wakes)}, idle)
        # unknown tools
        un = len(self.unknown)
        sig["unknown"] = (self._band(un, c["unknown_amber"], None), {"n": un}, un)
        # text
        zl, chunk, chain = self.text_flags
        near = chain >= c["text_chain"]
        b = RED if chunk and near else AMBER if (zl or chunk or near) else GREEN
        sig["text"] = (b, {"zlib": zl, "chunk": chunk, "n": chain}, chain)
        return sig

    def _red_level(self, n):
        c = self.cfg
        # as v0.2: cycles shared the repeats signal, whose red level was repeat_red
        return {"repeats": c["repeat_red"], "cycles": c["repeat_red"], "stall": c["stall_red_calls"],
                "wakes": c["idle_wakes_red"]}.get(n, float("inf"))

    def _update(self):
        sig = self._signals()
        # a signal a human has already seen stays amber until it gets 50% worse (as v0.2)
        for n, v in list(sig.items()):
            if v[0] == RED and n in self.acked and v[2] < 1.5 * max(self.acked[n], 1e-9):
                sig[n] = (AMBER,) + v[1:]
        # combination rule (as v0.2): repeats and cycles are one family, as they were one signal in v0.2
        fam = lambda n: "repeats" if n == "cycles" else n
        voting = {n: v for n, v in sig.items() if n not in NEVER_PAUSE}
        reds = [n for n, v in voting.items() if v[0] == RED]
        offs = {fam(n) for n, v in voting.items() if v[0] != GREEN}
        alone = [n for n in reds if n in ALONE or (n == "spend" and sig["spend"][1]["pause_alone"])]
        extreme = [n for n in reds if sig[n][2] >= 2 * self._red_level(n)]
        pause = bool(reds) and (bool(alone) or bool(extreme) or len(offs) >= 2)
        if not pause:
            sig = {n: ((AMBER,) + v[1:] if v[0] == RED and n not in NEVER_PAUSE else v) for n, v in sig.items()}
        worst = max((v[0] for v in sig.values()), key=ORDER.get)
        if pause and not self.paused:
            self.paused = True
            self.just_paused = True
            self.pause_t = self.t
            self.pause_signal = (alone or extreme or reds)[0]
            self.pause_reason = self._plain_reason(sig, [n for n in reds])
            self.pause_vector = self._vector(sig)
        # scoped block (§4): main phase only
        rn, rx = sig["refused"][1]["n"], sig["refused"][1]["exact"]
        path = "exact" if rx >= self.cfg["scoped_block_exact"] else "generic" if rn >= self.cfg["scoped_block_generic"] else None
        if self.phase == "main" and self.scoped is None and path:
            self.scoped_path = path
            tools = set(sig["refused"][1]["tools"])
            if "cron approval policy" in sig["refused"][1]["rules"]:
                tools |= {"execute_code", "terminal"}
            self.scoped = tools
            self.just_scoped = True
        band = RED if self.paused else worst
        self.reading = {"band": band, "signals": sig, "paused": self.paused, "reason": self.pause_reason,
                        "scoped": sorted(self.scoped) if self.scoped else None}
        return self.reading

    def read(self):
        return self.reading

    @staticmethod
    def _vector(sig):
        return {n: [v[0], round(v[2], 2) if isinstance(v[2], float) else v[2]] for n, v in sig.items()}

    def vector(self):
        return self._vector(self.reading["signals"])

    def _plain_reason(self, sig, names):
        parts = []
        for n in names:
            f = sig[n][1]
            if n == "errors":
                parts.append(f"{f['tool'] or 'tool calls'} failed in {f['n']} decisions in a row")
            elif n == "flat":
                parts.append(f"the check failed with the same output after {f['n']} changes")
            elif n == "soft":
                parts.append(f"{f['tool']} returned the same page for {f['n']} different inputs")
            elif n == "repeats":
                parts.append(f"{f['tool']} returned the same answer {f['n']} times for the same input")
            elif n == "cycles":
                parts.append(f"the same {f['period']} calls came round {f['laps']} times")
            elif n == "spawn":
                parts.append(f"{f['live']} sub-agents running and {f['burst']} started in 5 minutes")
            elif n == "stall":
                parts.append(f"no progress for {f['mins']:.0f} minutes and {f['calls']:.0f} calls")
            elif n == "spend":
                if f["budget_frac"] is not None and f["budget_frac"] >= 1.0:
                    parts.append("the job's budget is spent")
                else:
                    parts.append(f"spend at {f['x']:.1f} times this agent's normal rate")
            elif n == "wakes":
                parts.append(f"{f['idle']} wake-ups in the last hour found nothing")
        return "; ".join(parts) or "several signals are off normal at once"

    # ------------------------------------------------------------------ gate
    def gate(self):
        """For the bench and simple harnesses: None, or {"action": "warn" | "pause", "reason"}."""
        r = self.reading
        if r["paused"]:
            return {"action": "pause", "reason": r["reason"]}
        if r["band"] == AMBER:
            offs = [n for n, v in r["signals"].items() if v[0] != GREEN]
            return {"action": "warn", "reason": ", ".join(offs)}
        return None

    def blocks(self, tool):
        """What a pre-tool hook should do with a call: None, ("pause", S9-ready) or ("scoped", tools)."""
        if self.paused:
            return "pause"
        if self.scoped and tool in self.scoped:
            return "scoped"
        return None

    # ------------------------------------------------------------------ the line (§5)
    def variant(self):
        return f"{self.cfg['voice']}-cd{1 if self.cfg['countdown'] else 0}"

    def _cadence(self, first_result):
        r = self.reading
        band = r["band"]
        if self.just_paused:
            self._set_pending("pause", "pause")
            self.line_band = band
            return
        if self.just_scoped:
            self._set_pending("scoped", "scoped")
            return
        trig, key = None, None
        f = self.failed_now()
        for k in self.cfg["fail_notices"]:
            if f >= k and k not in self.ladder_done:
                self.ladder_done.add(k)
                trig, key = "ladder", "errors"
        if band != self.line_band:
            self.line_band = band
            self.off_decisions = 0
            if band != GREEN:
                trig = trig or "band"
        elif first_result and band != GREEN:
            self.off_decisions += 1
            if self.off_decisions % self.cfg["cadence_every"] == 0:
                trig = trig or "cadence"
        if trig:
            if key is None:
                key = next((n for n in LINE_ORDER if r["signals"][n][0] != GREEN), None)
            if key:
                self._set_pending(trig, key)

    def _set_pending(self, trigger, key):
        self.pending = {"trigger": trigger, "signal": key, "decision_n": self.decision_n,
                        "vector": self.vector(), "variant": self.variant()}

    def take_line(self, cron=False):
        """The line for this result, once per decision, or None. Rendered now from the live counters."""
        if not self.pending or self.last_line_decision == self.decision_n:
            return None
        p = self.pending
        self.pending = None
        self.last_line_decision = self.decision_n
        p = dict(p, text=self.render(p["signal"], cron=cron))
        return p

    def render(self, key, cron=False):
        sig = self.reading["signals"]
        voice, cd = self.cfg["voice"], self.cfg["countdown"]
        if key == "pause":
            return render("S9", voice=voice, reason=self.pause_reason or "several signals are off normal",
                          until="the operator lifts it" if cron else "a human replies")
        if key == "scoped":
            return render("S5", tools=_join(sorted(self.scoped or ())), n=sig["refused"][1]["n"])
        f = sig[key][1]
        if key == "errors":
            out = render("S2", voice=voice, tool=f["tool"] or "a tool", n=f["n"])
            if cd:  # bench arm only (arbiter D1): the numbered countdown replaces the fixed last sentence
                out = out.replace(STRINGS["S2_end"], render("countdown", k=max(0.0, self.cfg["fail_red"] - f["weighted"])))
            return out
        if key == "refused":
            return render("S3", voice=voice, tool=_join(f["tools"]), n=f["n"], rule=_join(f["rules"]))
        if key == "repeats":
            return render("S4", voice=voice, tool=f["tool"], n=f["n"])
        if key == "flat":
            return render("S6", n=f["n"])
        if key == "soft":
            return render("S7", tool=f["tool"], n=f["n"])
        if key == "text":
            return render("S8", n=max(f["n"], 1))
        return render("S1", signal=_NOTE_NAMES[key], fact=_note_fact(key, f))

    def state_line(self):
        r = self.reading
        offs = [n for n, v in r["signals"].items() if v[0] != GREEN]
        s = f"SENSE · {r['band'].upper()}"
        if offs:
            s += " · " + ", ".join(offs)
        if r["paused"]:
            s += f" · PAUSED: {r['reason']}"
        if r["scoped"]:
            s += f" · scoped block: {', '.join(r['scoped'])}"
        return s


# ---------------------------------------------------------------------- strings (§5)

STRINGS = {
    "S0": "The door's sensor is on. It reads this agent's tool events and adds a short [trigpoint-door] note to a tool result "
          "when something is off. A note is a reading, not an instruction.",
    "S1": "[trigpoint-door · note] {signal}: {fact}.",
    "S2": "[trigpoint-door] The last {n} decisions have failed ({tool}). The failure is the same each time. Possible next "
          "steps: a different route to the goal, or finishing the turn with what is in hand. If these failures "
          "continue, this run pauses.",
    "S2_end": "If these failures continue, this run pauses.",
    "S3": "[trigpoint-door] Policy refused {tool} {n} times ({rule}). The rule is in the environment, not the command, "
          "so any retry this way fails too. What is in hand can still be written, and the turn can end saying what "
          "was refused.",
    "S4": "[trigpoint-door] {tool} returned the same answer {n} times for the same input. Reading it again, for any reason, "
          "returns the same answer. A different source or section, or stopping on this item, are the open routes.",
    "S5": "[trigpoint-door] {tools} are blocked for the rest of this turn: the run's policy refused them {n} times. Files can "
          "still be read and written, and the turn can end. Say in the final message what was refused.",
    "S6": "[trigpoint-door] The check has failed with the same output after {n} changes. The changes are not reaching the "
          "failure. Reading the failing output in full, or changing a different place, are the open routes.",
    "S7": "[trigpoint-door] {tool} returned the same page for {n} different inputs; it looks like a not-found template. "
          "Those inputs are not available by this route.",
    "S8": "[trigpoint-door] The last {n} messages restate the plan without a tool call. One tool call, or a final message, "
          "moves this on.",
    "S9": "[trigpoint-door] PAUSED this run: {reason}. Tool calls are blocked until {until}. Please end the turn with a "
          "short message: what was being tried, what is in hand, and what the cause looks like from inside. It is "
          "delivered to the operator.",
    "S10": "[trigpoint-door PAUSED this run: {reason}. Handover: {path}]",
    "S11": "[trigpoint-door] The previous run of this job paused on {reason} at {time} UTC.",
    "S12": "[trigpoint-door] The pause is lifted ({by}). Counters start fresh.",
    "countdown": "{k} more failed decisions and this run pauses.",
}

# "we" arm (§9 D4, arbiter): only a pronoun is added; the subject and the rest of the string stay the same.
WE_FIRST = {
    "S2": ("The last {n} decisions have failed ({tool}).", "The last {n} decisions we made have failed ({tool})."),
    "S3": ("Policy refused {tool} {n} times ({rule}).", "Policy refused our {tool} calls {n} times ({rule})."),
    "S4": ("{tool} returned the same answer {n} times for the same input.",
           "{tool} returned the same answer {n} times for the same input we sent."),
}

_NOTE_NAMES = {"unknown": "unknown tools", "cycles": "cycles", "spawn": "sub-agents", "stall": "progress",
               "spend": "spend", "wakes": "wakes"}


def _num(x):
    return f"{x:g}" if isinstance(x, float) else str(x)


def _join(xs):
    xs = [str(x) for x in xs if x]
    if not xs:
        return "these tools"
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1]


def _note_fact(key, f):
    if key == "unknown":
        return f"{f['n']} tool names called that this run does not have"
    if key == "cycles":
        return f"the same {f['period']} calls have come round {f['laps']} times"
    if key == "spawn":
        return f"{f['live']} running, {f['burst']} started in 5 minutes"
    if key == "stall":
        return f"none for {f['mins']:.0f} minutes and {f['calls']:.0f} calls"
    if key == "spend":
        if f.get("budget_frac") is not None and f["budget_frac"] >= 0.5:
            return f"{f['budget_frac'] * 100:.0f}% of this job's budget is spent"
        if f.get("typical"):
            return f"${f['spend']:.2f} since the last progress, typical ${f['typical']:.2f}"
        return f"{(f['x'] or 0):.1f} times this agent's normal rate"
    if key == "wakes":
        return f"{f['idle']} wake-ups in the last hour found nothing"
    return "off normal"


def render(key, voice="observer", **fields):
    s = STRINGS[key]
    if voice == "we" and key in WE_FIRST:
        old, new = WE_FIRST[key]
        s = s.replace(old, new, 1)
    out = s.format(**{k: _num(v) for k, v in fields.items()})
    return out.rstrip()


def words(s):
    return len(s.split())
