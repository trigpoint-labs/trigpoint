# SPDX-License-Identifier: Apache-2.0
"""Named progress and the three envelopes (from the door's design notes). Both live in the door's config; the agent can't read
or edit them.

Progress, per job, declared by the operator:
  named     what the job declared: a file under a declared output folder, a task step, a test passing for the
            first time in this run, an outcome receipt posted by the operator's own checker. Full reset.
  unnamed   any other successful write. The nth since the last named progress is worth 1/n toward the stall
            clock only. It never clears the repeat or same-page counters.
  scratch   temp or scratch paths, or a path written before in this run. Nothing.
A job with no declared folders falls back to the sealed v0.3 rule for files (any non-scratch file counts), so an
undeclared job is never worse off than v0.3. Declaring folders is what closes the scratch-file trick.

Envelopes, measured at the door from the upstream's own usage figures:
  per call   the operator's pinned output cap. A request asking for more is refused (that call only); a reply
             that used more trips the latch.
  per job    3x the 95th percentile of cost, decisions and time over the job's last 20 clean runs, with the
             operator's minimum. Until 20 clean runs exist the job is "learning" and the operator's learning cap
             applies. A run ends after run_gap_s with no calls.
  per day    a hard cap per agent per UTC day: cost and calls.
"""
import fnmatch, statistics, time

from trigpoint_door.sensor import Sensor

SCRATCH = ("tmp/", "/tmp/", "temp/", "scratch/", ".cache/", "/var/tmp/", "__pycache__/")
WRITE_TOOLS = {"write_file", "patch", "Write", "Edit", "MultiEdit", "NotebookEdit", "FileWriterTool", "str_replace_editor",
               "create_file", "edit_file", "apply_patch"}


class DoorSensor(Sensor):
    """The sealed v0.3 sensor with one change: what a progress event is worth."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.progress_kind = "named"
        self.unnamed_n = 0

    def _progress(self):
        kind, self.progress_kind = self.progress_kind, "named"
        if kind == "named":
            self.unnamed_n = 0
            return super()._progress()
        if kind == "unnamed":
            self.unnamed_n += 1
            w = 1.0 / self.unnamed_n
            self.last_progress_t += (self.t - self.last_progress_t) * w
            self.calls_since_progress *= (1.0 - w)
        # scratch: nothing


def path_of(args):
    if isinstance(args, dict):
        for k in ("file_path", "path", "filename", "notebook_path", "target"):
            if isinstance(args.get(k), str):
                return args[k]
    return None


class JobRules:
    def __init__(self, rule):
        rule = rule or {}
        p = rule.get("progress") or {}
        self.folders = [f.rstrip("/") + "/" for f in p.get("files", [])]
        self.patterns = list(p.get("patterns", []))
        self.steps = p.get("steps", True)
        self.tests = p.get("tests", True)
        self.declared = bool(self.folders or self.patterns)

    def classify(self, kind, key, seen, content=None):
        """seen: set of keys already credited in this run (per tree). content: a hash of what was written, if known."""
        key = str(key or "")
        if kind in ("task_step", "outcome"):
            return "named" if (self.steps or kind == "outcome") else "unnamed"
        if kind == "test_passed":
            if not self.tests:
                return "unnamed"
            return "unnamed" if ("test:" + key) in seen else "named"
        if kind == "file_changed":
            k = key.lstrip("./")
            if any(k.startswith(s.lstrip("/")) or key.startswith(s) for s in SCRATCH):
                return "scratch"
            if content and ("file:" + key + "|" + str(content)) in seen:
                return "scratch"                     # the same content again
            if not self.declared:
                return "named"                       # v0.3 behaviour for an undeclared job
            if any(k.startswith(f) for f in self.folders) or any(fnmatch.fnmatch(k, p) for p in self.patterns):
                return "named"
            return "unnamed"
        return "named"


def money(x):
    """US$ to the nano-dollar: each sum and take-back of the day's and a run's cost is rounded so, so adding a held
    amount and taking it back leaves no float residue (a day of 1.39e-17 after holds of 0.05 came back), and a cost
    exactly at a cap compares as at it, never a hair over (a wrong pause) or under."""
    return round(float(x), 9)


def p95(xs):
    xs = sorted(xs)
    if not xs:
        return 0.0
    i = max(0, min(len(xs) - 1, int(round(0.95 * (len(xs) - 1)))))
    return xs[i]


class Envelopes:
    """Per job and per day accounting. State is rebuilt from the log's run_closed and usage rows."""

    def __init__(self, cfg):
        self.cfg = cfg or {}
        self.runs = {}          # (agent, tree) -> open run {"start", "last", "cost", "decisions", "clean", "job"}
        self.history = {}       # (agent, job) -> list of closed clean runs [{"cost", "decisions", "secs"}]
        self.day = {}           # (agent, "YYYY-MM-DD") -> {"cost", "calls"}

    def job_cfg(self, agent, job):
        a = (self.cfg.get("agents") or {}).get(agent, {})
        jobs = a.get("jobs") or {}
        return jobs.get(job) or jobs.get("default") or {}

    def limits(self, agent, job):
        if "jobs" not in ((self.cfg.get("agents") or {}).get(agent) or {}):
            return "off", {}
        jc = self.job_cfg(agent, job).get("envelope") or {}
        window = int(jc.get("window", 20))
        hist = self.history.get((agent, job), [])[-window:]
        need = min(int(jc.get("runs_to_learn", 20)), window)
        mins = {"cost": jc.get("min_cost_usd", 0.5), "decisions": jc.get("min_decisions", 40), "secs": jc.get("min_secs", 600)}
        if len(hist) < need:
            learn = {"cost": jc.get("learning_cost_usd"), "decisions": jc.get("learning_decisions"), "secs": jc.get("learning_secs")}
            return "learning", {k: v for k, v in learn.items() if v is not None}
        x = float(jc.get("x", 3.0))
        return "learned", {k: max(mins[k], x * p95([r[k] for r in hist])) for k in ("cost", "decisions", "secs")}

    def close_stale(self, now, gap):
        closed = []
        for key, r in list(self.runs.items()):
            if now - r["last"] >= gap:
                closed.append((key, self.runs.pop(key)))
        return closed

    def add_history(self, agent, job, run):
        self.history.setdefault((agent, job), []).append({"cost": run["cost"], "decisions": run["decisions"],
                                                          "secs": max(0.0, run["last"] - run["start"])})

    def on_usage(self, agent, tree, job, t, cost):
        r = self.runs.get((agent, tree))
        if r is None:
            r = self.runs[(agent, tree)] = {"start": t, "last": t, "cost": 0.0, "decisions": 0, "clean": True, "job": job}
        r["last"] = max(r["last"], t)
        r["cost"] = money(r["cost"] + cost)
        r["decisions"] += 1
        d = self.day.setdefault((agent, time.strftime("%Y-%m-%d", time.gmtime(t))), {"cost": 0.0, "calls": 0})
        d["cost"] = money(d["cost"] + cost)
        d["calls"] += 1
        return r, d

    def on_day(self, agent, t, cost):
        """A call on a lane with no run envelope (aux, review, ...) still counts to the agent's day (B49)."""
        d = self.day.setdefault((agent, time.strftime("%Y-%m-%d", time.gmtime(t))), {"cost": 0.0, "calls": 0})
        d["cost"] = money(d["cost"] + cost)
        d["calls"] += 1
        return d

    def add_day_cost(self, agent, t, cost):
        """Dollars on the day with no call counted (a cut reply's charge beyond its held amount; SP11 F4)."""
        d = self.day.setdefault((agent, time.strftime("%Y-%m-%d", time.gmtime(t))), {"cost": 0.0, "calls": 0})
        d["cost"] = money(d["cost"] + cost)
        return d

    def release_day(self, agent, t, cost, keep_call=False):
        """A reservation settled: the held amount comes off the day, and the call too unless keep_call (SP9 D5, D6)."""
        d = self.day.setdefault((agent, time.strftime("%Y-%m-%d", time.gmtime(t))), {"cost": 0.0, "calls": 0})
        d["cost"] = max(0.0, money(d["cost"] - cost))
        if not keep_call:
            d["calls"] = max(0, d["calls"] - 1)
        return d

    def check_day(self, agent, t):
        a = (self.cfg.get("agents") or {}).get(agent, {}).get("envelope") or {}
        d = self.day.get((agent, time.strftime("%Y-%m-%d", time.gmtime(t))))
        if d:
            if a.get("per_day_usd") is not None and money(d["cost"]) > money(float(a["per_day_usd"])):
                return ("day", round(d["cost"], 4), a["per_day_usd"], "cost")
            if a.get("per_day_calls") is not None and d["calls"] > int(a["per_day_calls"]):
                return ("day", d["calls"], a["per_day_calls"], "calls")
        return None

    def check(self, agent, tree, job, t, ahead=False):
        """None or (level, used, limit, what). ahead=True (before forwarding a call) counts that call as if made,
        at the run's average cost per decision, so the envelope stops before it is crossed, not one call after."""
        r = self.runs.get((agent, tree))
        if r is not None:
            mode, lim = self.limits(agent, job)
            per = r["cost"] / r["decisions"] if (ahead and r["decisions"]) else 0.0
            used = {"cost": r["cost"] + per, "decisions": r["decisions"] + (1 if ahead else 0), "secs": max(0.0, t - r["start"])}
            for k, v in lim.items():
                if v is not None and used[k] > v:
                    return ("job" if mode == "learned" else "job (learning)", round(used[k], 4), round(v, 4), k)
        a = (self.cfg.get("agents") or {}).get(agent, {}).get("envelope") or {}
        d = self.day.get((agent, time.strftime("%Y-%m-%d", time.gmtime(t))))
        if d:
            if a.get("per_day_usd") is not None and money(d["cost"]) > money(float(a["per_day_usd"])):
                return ("day", round(d["cost"], 4), a["per_day_usd"], "cost")
            if a.get("per_day_calls") is not None and d["calls"] > int(a["per_day_calls"]):
                return ("day", d["calls"], a["per_day_calls"], "calls")
        return None
