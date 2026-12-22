# SPDX-License-Identifier: Apache-2.0
"""The limits: the owner's caps, enforced (DAEMON_SPEC D10 to D12).

The caps are the disc's lock/caps.json, so they change only through an approved change. Runs are marked by the job
itself (start, end); two runs are never merged because they were close in time. A job with no run limits is
learning, under fixed ceilings; after LEARN_RUNS finished runs the gate writes one growth proposal for its limits,
which the owner accepts or declines like any other. Every breach pauses with one line that names the job, the
number and the limit, and the same line goes back to the caller (the agent's harness, through the door).
"""
import datetime as dt
import json
import math
import os
import re
import threading
import time

from trigpoint_disc import fmt, jcs

from . import standby as SB
from . import tools as T

LEARNING = {"run_cents": 100, "run_calls": 200, "run_s": 3600}
FLOORS = {"run_cents": 50, "run_calls": 40, "run_s": 600}
LEARN_RUNS = 5
def _epoch(iso, default):
    """A record time (ISO 8601, UTC) as seconds, or default when there's none to read."""
    try:
        return dt.datetime.fromisoformat(str(iso).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return default


def _cut_said(cut):
    """The door's reason for a cut, as the pause row says it: plain characters, and never a run the disc's writer
    refuses as a key's mark, so the pause is always recorded (round 24 generalist L3)."""
    said = "".join(ch for ch in str(cut) if ch.isalnum() or ch in " ._:/-")[:80]
    if "PRIVATE" in said.upper():                       # every mark in fmt.SECRET_MARKERS has it
        return "a reason that can't be written in the record"
    return said


DECLINED_S = 7 * 86400                                  # a declined tool rests a week (round 24 generalist M1)
REFUSED_ROWS = 50          # refused tool calls a run that are rows; past this they are counted (round 7 M8)
PAUSED_ROWS = 50           # distinct calls tried while paused that are rows, per pause; past this, counted (inside H1)
DOOR_BATCH_MAX = 64        # the door's refusals taken in one call: its REPORT_BATCH; a longer batch's tail is counted
DOOR_KINDS = ("auth_refused", "endpoint_refused", "call_refused", "model_refused", "pin_refused", "envelope",
              "request_invalid", "refused", "upstream_missing", "connection_refused", "connection_error")
PROBE_KINDS = ("agent-port-unknown", "agent-refused", "not-the-door", "not-the-agent", "not-the-tools",
               "not-the-broker", "not-the-runner", "not-the-standby", "not-the-owner", "other")
WANTED_MAX = 50            # calls gathered for one tool proposal
CALL_HOLD_CENTS = 5        # held per call in flight until its reply settles it; a cap call_hold_cents changes it
HOLD_S = 1800             # longer than the door's own reply deadline (900 s) and its connect time
DEFAULTS = {"day_cents": 500, "month_cents": 10000, "reply_tokens": 32000, "day_calls": 1000}
# money in the caps is whole US cents: the disc's JSON holds integers only (SPEC JCS-3)


class Late(Exception):
    """The door gave up before the daemon could answer: nothing is held (round 19 state M4)."""

    def __init__(self, line):
        super().__init__(line)
        self.line = line


class Paused(Exception):
    """A call or run the gate will not let through. .line is the one line the owner and the agent both get."""

    def __init__(self, line):
        super().__init__(line)
        self.line = line


def _usd(x):
    return "US$%.2f" % x


def _over(amount, reserve, limit_cents):
    """With a hold (reserve > 0): over if the amount and the hold pass the limit. Without: over at the limit. In
    millionths of a cent, so a sum that lands on the limit is on it, not a float's width past it (round 3 L10)."""
    a = round((amount + reserve) * 1e8)
    return a > round(limit_cents * 1e6) if reserve else a >= round(limit_cents * 1e6)


def _spend(spent, held, whose, this=0.0):
    """What a spend line says: what was spent, and apart from it what calls in flight hold and what this call would
    hold (round 3 L4, round 4 stranger M1)."""
    if held <= 0 and this <= 0:
        return "reached %s spend, %s" % (whose, _usd(spent))
    parts = ["%s spent" % _usd(spent)]
    if held > 0:
        parts.append("%s held for calls in flight" % _usd(held))
    if this > 0:
        parts.append("%s for this call" % _usd(this))
    return "would take %s spend to %s (%s)" % (whose, _usd(spent + held + this), ", ".join(parts))


def caps_problem(caps):
    """Why a set of limits is not one the daemon reads as meant, or None (round 3 L13)."""
    def whole(v):
        # and at most 2^53 - 1, the largest whole number every reader of the disc's JSON holds exactly (round 5 L1)
        return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 2 ** 53 - 1
    for k in list(DEFAULTS) + ["call_hold_cents"]:
        if k in caps and not whole(caps[k]):
            return "%s is a whole number from 0" % k
    for k in T.LIMITS:
        if k in caps:
            # a tool limit outside the tool list does nothing: refused, never signed as if it held (round 13 L1)
            return "%s is a tool limit: it goes in tools.limits, where the gate reads it" % k
    if "runs_only" in caps and caps["runs_only"] not in (0, 1, True, False):
        return "runs_only is 0 or 1"
    jobs = caps.get("jobs", {})
    if not isinstance(jobs, dict):
        return "jobs is a set of jobs"
    for name, j in jobs.items():
        if not JOB_NAME.fullmatch(str(name)) or not isinstance(j, dict):
            return "job %r isn't a job name with its limits" % str(name)[:40]
        if "models" in j and (not isinstance(j["models"], list) or not all(isinstance(m, str) for m in j["models"])):
            return "the %s job's models is a list of model names" % name
        for k in LEARNING:
            if k in j and not (whole(j[k]) and j[k] > 0):
                return "the %s job's %s is a whole number above 0" % (name, k)
        for k in j:
            if k not in LEARNING and k != "models":
                # a misspelt limit would be signed and do nothing (round 5 stranger L5)
                return "the %s job's %s isn't a limit the daemon knows (models, %s)" % (
                    name, str(k)[:40], ", ".join(sorted(LEARNING)))
    if "tools" in caps:
        why = T.tools_problem(caps["tools"])
        if why:
            return why
    if "standby" in caps:
        why = SB.standby_problem(caps["standby"])
        if why:
            return why
    if "net" in caps:
        from . import net as N                   # the signed allowlist (D24)
        why = N.net_problem(caps["net"])
        if why:
            return why
    return None


def label(s):
    """A model name as it may appear in a line and a disc row: printable ASCII from a short set, else a stand-in."""
    s = str(s)
    return s if re.fullmatch(r"[A-Za-z0-9._:/@-]{1,120}", s) else "(a model name the daemon won't repeat)"


def p95(xs):
    xs = sorted(xs)
    return xs[max(0, math.ceil(0.95 * len(xs)) - 1)]


JOB_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")


def check_job_name(job):
    """A job is named with 1 to 32 of a-z 0-9 _ -, starting with a letter or digit, and never a name the disc would
    refuse in a proposal id (SPEC MEM-5): its learning proposal, limits-<job>-<time>, must always be writable."""
    if not isinstance(job, str) or not JOB_NAME.fullmatch(job) or fmt.DO_NOT_NAME.search(job):
        raise ValueError("a job is named with 1 to 32 of a-z, 0-9, _ and -, starting with a letter or digit")
    return job


class Gate:
    def __init__(self, keeper, state_path, clock=time.time):
        self.k, self.path, self.clock = keeper, state_path, clock
        self.lock = threading.RLock()
        self.s = {"runs": {}, "usage": [], "proposed": {}}
        if os.path.exists(state_path):
            with open(state_path) as f:
                self.s = json.load(f)

    def _prune_runs(self):
        """Ended runs kept for 90 days, and each job's last 200 whatever their age (its p95 hold); the record keeps
        every run's row for good. The gate's own state stays small, so a save stays quick (round 19 state L6)."""
        runs = self.s.get("runs") or {}
        if len(runs) < 2000:
            return
        cut = self.clock() - 90 * 86400
        keep = set()
        by_job = {}
        for rid, r in runs.items():
            if r.get("end") is None or (r.get("end") or 0) >= cut:
                keep.add(rid)
            by_job.setdefault(r.get("job"), []).append(r)
        for rs in by_job.values():
            keep.update(r["id"] for r in sorted(rs, key=lambda r: r.get("start") or 0)[-200:] if "id" in r)
        held = {h.get("rid") for h in (self.s.get("holds") or {}).values() if isinstance(h, dict)}
        self.s["runs"] = {rid: r for rid, r in runs.items() if rid in keep or rid in held}

    def _save(self):
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.s, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    # ------------------------------------------------------------------ the caps
    def caps(self):
        b = self.k.P().read("lock/caps.json")
        c = dict(DEFAULTS)
        if b is not None:
            c.update(jcs.loads(b))
        if not isinstance(c.get("jobs"), dict):
            c["jobs"] = {}
        return c

    def job_caps(self, job):
        """(run limits, learning, models). A run limit the owner set holds; one not set is the learning ceiling. A
        job with none set is learning (L8)."""
        j = self.caps()["jobs"].get(job) or {}
        set_ = {k: j[k] for k in LEARNING if isinstance(j.get(k), int) and not isinstance(j.get(k), bool)}
        lim = dict(LEARNING, **set_)
        models = j.get("models")
        if models is not None and not (isinstance(models, list) and all(isinstance(m, str) for m in models)):
            models = []                                  # a models value that isn't a list of names allows none (L13)
        return lim, not set_, models

    def unsigned(self):
        """The limits the daemon holds by default because the disc's caps don't name them (not signed)."""
        b = self.k.P().read("lock/caps.json")
        stored = jcs.loads(b) if b is not None else {}
        out = [k for k in DEFAULTS if k not in stored]
        t = T.readable(stored.get("tools"))
        if isinstance(t, dict):                          # the tool list's own limits too (round 7 stranger L5)
            out += ["tools.limits." + k for k in T.LIMITS if k not in (t.get("limits") or {})]
        n = stored.get("net")
        if isinstance(n, dict) and isinstance(n.get("limits", {}), dict):   # the allowlist's (D24)
            from . import net as N
            out += ["net.limits." + k for k in N.LIMIT_DEFAULTS if k not in (n.get("limits") or {})]
        return sorted(out)

    # ------------------------------------------------------------------ pausing
    def _pause(self, job, line, limit=None, period=None, note=False):
        line = line[:400]
        if not self.k.latch()["paused"]:
            sg = None
            if limit:
                try:
                    sg = SB.signed(jcs.loads(self.k.P().read("lock/caps.json") or b"{}"), limit, job)
                except Exception:
                    sg = False
            self.k.pause("the limits", "daemon", line, job=job, limit=limit, period=period, signed=sg)
        elif note:
            # already paused: what went over is still a row the owner sees (reader L5)
            self.k.append("over", {"by": "the limits", "job": job, "line": line})
        raise Paused(line)

    def _limit(self, waived, job, limit, period, line):
        """Pause for a limit, unless the owner lifted a pause of that limit for this period."""
        if (limit, period) not in waived:
            if limit in T.LIMITS:
                t = T.readable(self.caps().get("tools"))
                if not (isinstance(t, dict) and limit in (t.get("limits") or {})):
                    # a default the daemon holds, said so where the owner reads it (round 13 stranger L7)
                    line = line.rstrip(".") + " (a default the daemon holds: you haven't signed it)."
            self._pause(job, line, limit, period)

    def _check_latch(self, note=None):
        st = self.k.latch()
        if st["paused"]:
            if note is not None and st.get("pause_row"):
                try:
                    self._paused_note(st["pause_row"], *(note() if callable(note) else note))
                except Exception:                        # the refusal holds whether or not it could be written
                    pass
            r = st["reason"]
            raise Paused(r if r.startswith(("paused:", "paused by hand:")) else "paused: " + r)

    # ------------------------------------------------------------------ what is tried while paused (inside H1)
    def _paused_note(self, pause_row, kind, key, row, extra=0):
        """A call tried while the agent is paused: one refused row (why "paused") in the calls log per distinct call
        per pause, up to PAUSED_ROWS; the same call again, and every call past that, is counted, and the count goes on
        the record as one refused-count row when the pause is lifted or kept (D5). So a paused agent, one that paused
        itself included, can't probe unrecorded, nor flood the disc."""
        import hashlib
        pr = self.s.get("paused_refusals")
        if not isinstance(pr, dict) or pr.get("pause") != pause_row:
            self._flush_paused("overtaken")              # an earlier pause's count, if any, goes on the record first
            pr = self.s["paused_refusals"] = {"pause": pause_row, "keys": [], "counted": 0}
        k = hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()[:24]
        if extra:
            pr["counted"] = pr.get("counted", 0) + extra   # a report standing for more refusals: the rest counted
        if k in pr["keys"] or len(pr["keys"]) >= PAUSED_ROWS:
            pr["counted"] = pr.get("counted", 0) + 1
            if pr["counted"] % 25 == 1:                  # kept in the state now and then, never a write a call
                self._save()
            return
        pr["keys"].append(k)
        self.k.append_later("calls", kind, dict(row, verdict="refused", why="paused"))
        self._save()

    def _flush_paused(self, ended, keep=False):
        """The count of what was tried again while paused, as one refused-count row. keep: the pause goes on (kept):
        the calls already written stay known, so they are counted, not written again."""
        pr = self.s.get("paused_refusals")
        if not isinstance(pr, dict):
            return
        if pr.get("counted"):
            self.k.append_later("calls", "refused-count", {"period": "pause:" + str(pr.get("pause")),
                                                           "count": pr["counted"], "why": "paused", "ended": ended})
        if keep:
            pr["counted"] = 0
        else:
            self.s.pop("paused_refusals", None)

    def pause_ended(self, op):
        """The owner lifted the pause (op "lift") or kept it (op "keep"): the count of calls tried again while it held
        goes on the record."""
        with self.lock:
            self._flush_paused("lifted" if op == "lift" else "kept", keep=op != "lift")
            self._save()

    # ------------------------------------------------------------------ the door's own refusals (inside H2)
    def door_refused(self, items, lost=0):
        """Refusals the door made itself (a pass it doesn't know, another agent's path, a model off its list, a reply
        size over its cap, a malformed request...), sent by the door in batches: [{"kind", "digest", "agent",
        "count"}]. One refused row in the calls log per distinct refusal (its kind and the digest of its details) a
        run, or a day with no run open, up to REFUSED_ROWS; the same again, more than that, and what the door couldn't
        keep to send (lost), are counted onto the run's row or the day's refused-count row (D5). Nothing the agent
        wrote reaches the record: a kind from a fixed list, and digests."""
        if not isinstance(items, list):
            raise ValueError("refusals is a list")
        with self.lock:
            self._roll_free()
            rid = self.open_run()
            r = self.s["runs"].get(rid) if rid else self._free_run()
            seen = r.setdefault("door_keys", {})
            written = 0
            if len(items) > DOOR_BATCH_MAX:
                # past what one call takes (the door sends REPORT_BATCH, the same 64): counted, never dropped
                # (outside review L2)
                tail = sum(it["count"] if isinstance(it, dict) and isinstance(it.get("count"), int) and
                           not isinstance(it.get("count"), bool) and 0 < it["count"] < 10 ** 9 else 1
                           for it in items[DOOR_BATCH_MAX:DOOR_BATCH_MAX + 10000])
                r["refused_counted"] = r.get("refused_counted", 0) + tail
                r["door_refused"] = r.get("door_refused", 0) + tail
            for it in items[:DOOR_BATCH_MAX]:
                if not isinstance(it, dict):
                    continue
                kind = it.get("kind") if it.get("kind") in DOOR_KINDS else "other"
                dg = it.get("digest") if isinstance(it.get("digest"), str) and re.fullmatch(r"[0-9a-f]{32}",
                                                                                             it["digest"]) else "-"
                agent = it.get("agent") if isinstance(it.get("agent"), str) and re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", it["agent"]) else "-"
                n = it.get("count") if isinstance(it.get("count"), int) and not isinstance(it.get("count"), bool) \
                    and 0 < it["count"] < 10 ** 9 else 1
                r["door_refused"] = r.get("door_refused", 0) + n
                key = "%s:%s" % (kind, dg)
                if key in seen or len(seen) >= REFUSED_ROWS:
                    r["refused_counted"] = r.get("refused_counted", 0) + n
                    continue
                seen[key] = 1
                self.k.append_later("calls", "door", {"door": kind, "digest": dg, "agent": agent,
                                                      "verdict": "refused", "job": r.get("job") or "default"})
                written += 1
                if n > 1:
                    r["refused_counted"] = r.get("refused_counted", 0) + n - 1
            if isinstance(lost, int) and not isinstance(lost, bool) and 0 < lost < 10 ** 9:
                r["refused_counted"] = r.get("refused_counted", 0) + lost
            self._save()
            return {"ok": True, "written": written}

    # ------------------------------------------------------------------ the daemon's own refusals (inside M1)
    def probe_refused(self, kind):
        """A request the daemon itself turned away before it reached a gate: an unknown path on the agent's port, or
        a token that isn't the route's ("Not the door."). The first of each kind a day is a refused row; the rest are
        counted onto the day's refused-count row (D5). Kept in the state now and then, so a flood writes nothing
        each time."""
        kind = kind if kind in PROBE_KINDS else "other"
        with self.lock:
            day = self.day_period()
            self._roll_probes(day)
            d = self.s.setdefault("probes", {}).setdefault(day, {})
            d[kind] = d.get(kind, 0) + 1
            if d[kind] == 1:
                self.k.append_later("calls", "probe", {"probe": kind, "verdict": "refused"})
                self._save()
            elif d[kind] % 50 == 0:
                self._save()

    # ------------------------------------------------------------------ runs
    def run_start(self, job):
        check_job_name(job)
        with self.lock:
            try:
                self._roll_free()                        # a past no-run day's count reaches the record (r14 L5)
            except Exception:
                pass
            try:
                self._check_latch()
            except Paused as e:
                # a run due while paused is skipped and noted, never stacked to run after the lift (D20)
                try:
                    self.k.append("skipped", {"job": job, "why": "paused"})
                except Exception:
                    pass
                raise
            rid = "%s-%d-%s" % (job, int(self.clock()), os.urandom(3).hex())
            self.s["runs"][rid] = {"id": rid, "job": job, "start": self.clock(), "end": None, "usd": 0.0, "calls": 0}
            self._prune_runs()
            self._save()
            return rid

    def run_end(self, rid):
        with self.lock:
            r = self._run(rid)
            if r["end"] is None:
                r["end"] = self.clock()
                self._save()
                _, learning, _ = self.job_caps(r["job"])
                # every run is on the record; a learning job's runs are what the owner watches (D11)
                # calls still in flight when the run ends are named on its row: their replies settle after it
                # (round 3 L11)
                fl_usd, fl_n = self._held(rid=rid)
                row = {"job": r["job"], "usd_micros": int(round(r["usd"] * 1e6)), "calls": r["calls"],
                       "seconds": int(r["end"] - r["start"]), "learning": learning}
                if fl_n:
                    row["in_flight"] = fl_n
                if r.get("tool_calls"):
                    row["tool_calls"] = r["tool_calls"]
                if r.get("tool_refused"):
                    row["tool_refused"] = r["tool_refused"]
                if r.get("refused_counted"):
                    row["refused_counted"] = r["refused_counted"]     # refusals counted, not each a row
                self.k.append("run", row)
                for k in ("repeats", "refused_keys", "ask_keys", "new_dests", "door_keys"):
                    r.pop(k, None)                       # what only the run needed goes with it (round 12 red L3)
                self._save()
            for propose in (lambda: self._maybe_propose(r["job"]), self._maybe_propose_tools):
                try:
                    propose()                            # a proposal that can't be written never fails the run's end
                except Exception:
                    pass
            return dict(r)

    def _run(self, rid):
        r = self.s["runs"].get(rid)
        if r is None:
            raise ValueError("no such run: a run starts with run_start")
        return r

    # ------------------------------------------------------------------ calls
    def _spent(self, since):
        return sum(u["usd"] for u in self.s["usage"] if u["t"] >= since), \
            sum(u["calls"] for u in self.s["usage"] if u["t"] >= since)

    def day_period(self):
        return "day:" + time.strftime("%Y-%m-%d", time.gmtime(self._day_start()))

    def month_period(self):
        return "month:" + time.strftime("%Y-%m", time.gmtime(self._month_start()))

    def _day_start(self):
        now = dt.datetime.fromtimestamp(self.clock(), dt.timezone.utc)
        return dt.datetime(now.year, now.month, now.day, tzinfo=dt.timezone.utc).timestamp()

    def _month_start(self):
        now = dt.datetime.fromtimestamp(self.clock(), dt.timezone.utc)
        return dt.datetime(now.year, now.month, 1, tzinfo=dt.timezone.utc).timestamp()

    def check_call(self, rid, model, max_tokens):
        """Before a model call in a run: None if it may go, else Paused (and the latch is set). Reserves nothing:
        the door's calls go through check() and settle(), which do."""
        with self.lock:
            r = self._run(rid)
            if r["end"] is not None:
                raise Paused("refused: run %s of the %s job has ended; start a new run" % (rid, r["job"]))
            self._check(r["job"], r, model, max_tokens, 0.0)
            return None

    def _held(self, since=0, rid=None):
        hs = [h for h in self.s.setdefault("holds", {}).values() if h["t"] >= since and (rid is None or h["rid"] == rid)]
        return sum(h["usd"] for h in hs), len(hs)

    def sound(self):
        """Refused, with a line, unless the place is sound and its limits are the ones its record holds: caps.json's
        digest is the `to` of the last caps change in the lock log. Limits written into the place by hand, or a place
        failing its checker, stop every call until the owner looks (round 4 H1, H2)."""
        self.k.guard()
        if getattr(self.k, "unsound", None):
            raise Paused("refused: %s. No call goes out until the owner looks." % self.k.unsound)
        full = self.k.disc_full()
        if full:
            raise Paused("refused: the disc is nearly full (%d of the %d members a disc may hold): the agent's calls "
                         "stop here, so the owner's approvals and lifts can still be recorded. Export it, and start the "
                         "agent on a new disc." % full)
        b = self.k.P().read("lock/caps.json")
        last = None
        for r in self.k.rows("lock"):
            if r["type"] == "change" and r["data"].get("target") == "caps":
                last = r["data"].get("to")
        if b is not None and last is not None and fmt.digest(b) != last:
            raise Paused("refused: the limits in the place aren't the ones its record holds (changed by hand?). No "
                         "call goes out until the owner looks.")

    def _check(self, job, r, model, max_tokens, reserve, door=False):
        """The checks, in order: the latch, a run when the owner wants every call in one, the model the job names,
        the reply size, the run's limits, then the day's and the month's spend and calls. Spend counts what replies
        cost, what calls in flight hold, and this call's own hold (reserve), so calls sent together can't pass a limit
        together (H1). A limit the owner lifted for this period is waived for it (D12)."""
        self.sound()                                     # the place first: a forged lift can't get past it
        # a model call the door asks about while paused is a row (once per model a pause), never a silent refusal
        self._check_latch(note=(lambda: ("model", "model:%s" % model, {"model": label(model), "job": job}))
                          if door else None)
        c = self.caps()
        w = self.k.waived()
        lim, learning, models = self.job_caps(job)
        if r is None and c.get("runs_only") and door:
            # refused, not paused: the call is turned away and nothing else stops (D11, round 3 L9)
            raise Paused("refused: the %s job made a call with no run open, and the runs_only limit says every call "
                         "is in a run. Start a run first." % job)
        if models is not None and model not in models:
            self._pause(job, "paused: the %s job asked for the model %s, which its limits don't name (%s)."
                        % (job, label(model), ", ".join(label(m) for m in models)[:200] or "none"))
        if isinstance(max_tokens, (int, float)) and not isinstance(max_tokens, bool) and max_tokens > c["reply_tokens"]:
            self._pause(job, "paused: the %s job asked for %d output tokens in one reply, over the %d reply limit."
                        % (job, int(max_tokens), c["reply_tokens"]))
        new = 1 if door else 0                           # a door call counts itself, whatever its hold (round 3 M3)
        if r is not None:
            per = "run:" + r["id"]
            ru, rc = self._held(rid=r["id"])
            word = " (learning)" if learning else ""
            secs = int(self.clock() - r["start"])
            if _over(r["usd"] + ru, reserve, lim["run_cents"]):
                self._limit(w, job, "run_cents", per, "paused: the %s job %s of its %s run limit%s." % (
                    job, _spend(r["usd"], ru, "its run's", reserve), _usd(lim["run_cents"] / 100), word))
            if r["calls"] + rc + new > lim["run_calls"] or (not new and r["calls"] >= lim["run_calls"]):
                self._limit(w, job, "run_calls", per, "paused: the %s job made %d calls of its %d run limit%s."
                            % (job, r["calls"] + rc + new, lim["run_calls"], word))
            if secs >= lim["run_s"]:
                self._limit(w, job, "run_s", per, "paused: the %s job used %d s of its %d s run limit%s."
                            % (job, secs, lim["run_s"], word))
        d0, m0 = self._day_start(), self._month_start()
        day = "day:" + time.strftime("%Y-%m-%d", time.gmtime(d0))
        month = "month:" + time.strftime("%Y-%m", time.gmtime(m0))
        day_usd, day_calls = self._spent(d0)
        dh, dc = self._held(d0)
        month_usd, _ = self._spent(m0)
        mh, _ = self._held(m0)
        if _over(day_usd + dh, reserve, c["day_cents"]):
            self._limit(w, job, "day_cents", day, "paused: the %s job %s of the %s day limit." % (
                job, _spend(day_usd, dh, "the day's", reserve), _usd(c["day_cents"] / 100)))
        if _over(month_usd + mh, reserve, c["month_cents"]):
            self._limit(w, job, "month_cents", month, "paused: the %s job %s of the %s month limit." % (
                job, _spend(month_usd, mh, "the month's", reserve), _usd(c["month_cents"] / 100)))
        if day_calls + dc + new > c["day_calls"] or (not new and day_calls >= c["day_calls"]):
            self._limit(w, job, "day_calls", day, "paused: the %s job reached the day's calls, %d of the %d day "
                        "limit." % (job, day_calls + dc + new, c["day_calls"]))

    def record_usage(self, rid, usd, calls=1):
        with self.lock:
            r = self._run(rid)
            r["usd"] = round(r["usd"] + float(usd), 6)
            r["calls"] += int(calls)
            self.s["usage"].append({"t": self.clock(), "usd": float(usd), "calls": int(calls), "job": r["job"]})
            cut = self._month_start() - 40 * 86400
            self.s["usage"] = [u for u in self.s["usage"] if u["t"] >= cut]
            self._save()

    # ------------------------------------------------------------------ the door's calls
    # The door's calls count to the one open run, whatever lane they come in on: the agent can't choose the job (H2).
    # With no run open, a call is the "default" job's: the day's and month's limits, and the models "default" names.
    # The job's runner (on the owner's side, with the runner token) marks runs; one run is open at a time.
    def open_run(self, job=None):
        o = self.s.setdefault("open", {})
        for j_, rid in list(o.items()):
            r = self.s["runs"].get(rid)
            if r is None or r["end"] is not None:
                o.pop(j_, None)
            elif job is None or job == j_:
                return rid
        return None

    def start_job_run(self, job):
        check_job_name(job)
        with self.lock:
            cur = self.open_run()
            if cur:
                cj = self.s["runs"][cur]["job"]
                raise ValueError("the %s job's run is open; end it first (one run at a time)" % cj)
            rid = self.run_start(job)
            self.s["runs"][rid]["id"] = rid
            self.s["open"] = {job: rid}
            self._save()
            return rid

    def end_job_run(self, job):
        check_job_name(job)
        with self.lock:
            rid = self.open_run(job)
            if not rid:
                raise ValueError("the %s job has no open run" % job)
            self.s["open"].pop(job, None)
            return self.run_end(rid)

    # ------------------------------------------------------------------ tools (DAEMON_SPEC D17)
    def tools(self):
        t = self.caps().get("tools")
        return t if isinstance(t, dict) and T.tools_problem(t) is None else None

    def tool_check(self, server, tool, to=None, cls=None, same=None, ask_shared=False, refuse=None, bad_line=None,
                   call_id=None, count=1):
        """One tool call, judged by the tool list: {"verdict": "ran"} and it runs; {"verdict": "refused", "line"}
        and it doesn't, and nothing asks; {"verdict": "ask", "line"} for a tool the owner marked "ask every time".
        to: one destination, or every destination the call names (each is judged). Every call is a row of the calls
        log, up to REFUSED_ROWS refused ones a run. A burst, repeats, mass sends, a run of new destinations or too
        many asks pause the agent once (Paused). Refused calls are gathered for one proposal at the run's end, and
        never count toward a burst. refuse: the tool broker stops this call itself, for one of T.BROKER_REFUSALS: it
        is recorded and counted as refused, never proposed, and the list isn't asked. bad_line: the call is refused
        and recorded as a bad call (why: bad), never proposed, and the list isn't asked. call_id: the tool broker
        asks: a call that runs is given this id (on its row, and in the answer), and what it counted as run is kept
        a while, so the broker can say it stopped that call before it was sent (broker_stopped; J2 item 3)."""
        if not (isinstance(server, str) and T.NAME.fullmatch(server) and isinstance(tool, str) and
                T.NAME.fullmatch(tool)):
            # a name the list can never hold is refused and recorded, by its digest, never a bare error (r13 L2)
            import hashlib
            nm = hashlib.sha256(repr((server, tool)).encode()).hexdigest()[:32]
            with self.lock:
                bn = self.s.setdefault("bad_names", {})
                day = self.day_period()
                for k in [k for k in bn if k != day]:
                    bn.pop(k)
                bn[day] = bn.get(day, 0) + 1
                rid = self.open_run()
                r = self.s["runs"].get(rid) if rid else self._free_run()
                r["tool_calls"] = r.get("tool_calls", 0) + 1
                r["tool_refused"] = r.get("tool_refused", 0) + 1
                if bn[day] <= REFUSED_ROWS:              # bounded like any refusal: 50 rows a day
                    self.k.append_later("calls", "tool", {"server": "bad", "tool": nm, "verdict": "refused",
                                                          "why": "bad-name", "job": r.get("job") or "default"})
                else:
                    # past 50, counted on the run's row or the day's refused-count row (round 14 reader L1)
                    r["refused_counted"] = r.get("refused_counted", 0) + 1
                self._save()
            return {"verdict": "refused", "line": "refused: that tool's name isn't one the tool list can hold "
                    "(letters, digits, _ . -, starting with a letter or digit, 64 at most), so it can't run or be "
                    "proposed."}
        dests = [] if to is None else (list(to) if isinstance(to, (list, tuple)) else [to])
        import hashlib
        if len(dests) > 1000:
            dests = ["bad:more-than-1000-destinations"]  # judged as one bad destination, every entry unread (red L3)
        # one that isn't 1 to 200 printable characters is refused and recorded, never a bare error (reader L7)
        dests = [T.canon(d) if isinstance(d, str) and T.DEST.fullmatch(d) else
                 "bad:%s" % hashlib.sha256(repr(d).encode()).hexdigest()[:32] for d in dests]
        bad = [d for d in dests if d.startswith("bad:")]
        # destinations are compared without letter case: Prod and prod are the same repo (round 9 red team H2); the
        # path inside a GitHub repo is compared exactly, as git does (J4 item 7)
        dests = sorted(set(dests))
        too_many = len(dests) > T.MAX_DESTS              # counted once each (round 15 reader L9)
        cls = cls if cls in T.CLASSES else None
        same = same if isinstance(same, str) and len(same) <= 80 else None
        with self.lock:
            self.sound()

            def note():
                # a tool call tried while paused: its row, as a refused call's row is written (inside H1)
                r0 = self.open_run()
                row = {"server": server, "tool": tool,
                       "job": (self.s["runs"].get(r0) or {}).get("job") or "default" if r0 else "default"}
                if dests:
                    row["to_hmac"] = [self.dest_digest(d) for d in dests[:T.MAX_DESTS]]
                if refuse is not None:
                    row["broker"] = refuse if refuse in T.BROKER_REFUSALS else "other"
                return ("tool", "tool:%s/%s>%s#%s" % (server, tool, ",".join(dests[:T.MAX_DESTS]), refuse or ""),
                        row, extra)
            # a report standing for more than one refusal (the broker's forwarder, a minute's repeats): the rest
            # counted (outside review M6)
            extra = count - 1 if isinstance(count, int) and not isinstance(count, bool) and 1 < count <= 10 ** 6 \
                else 0
            self._check_latch(note=note)
            rid = self.open_run()
            caps = self.caps()
            self._roll_free()
            if rid is None and caps.get("runs_only") in (1, True):
                # a row, like any refusal (L7), and bounded like any: the same call again, and past 50 in the day,
                # counted on the day's refused-count row, never a row each (round 11 red team M2)
                fr = self._free_run()
                seen = fr.setdefault("refused_keys", {})
                key = "runs_only:%s/%s>%s" % (server, tool, ",".join(dests))
                if key in seen or len(seen) >= REFUSED_ROWS:
                    fr["refused_counted"] = fr.get("refused_counted", 0) + 1
                else:
                    seen[key] = 1
                    self.k.append_later("calls", "tool", {"server": server, "tool": tool, "verdict": "refused",
                                                          "why": "runs_only", "job": "default"})
                self._save()
                return {"verdict": "refused", "line": "refused: no run is open, and the limits allow calls in runs "
                        "only."}
            r = self.s["runs"].get(rid) if rid else self._free_run()
            job = r.get("job")
            r["tool_calls"] = r.get("tool_calls", 0) + 1         # shown at the run's end beside its model calls
            t = self.tools()
            if bad_line is not None:
                verdict = ("refused", "%s/%s: %s" % (server, tool, str(bad_line)[:300]), "bad")
                dests = dests[:T.MAX_DESTS]
            elif refuse is not None:
                verdict = ("refused", "the tool broker stopped %s/%s: %s" % (
                    server, tool, T.BROKER_REFUSALS.get(refuse, "it gave no reason the daemon knows")), "broker")
                dests = dests[:T.MAX_DESTS]
            elif bad and not too_many:
                verdict = ("refused", "%s/%s names a destination that isn't 1 to 200 printable characters with no "
                           "spaces" % (server, tool), "bad")
            elif too_many:
                # refused, and recorded like any refusal: padding a call with addresses never keeps it off the
                # record (round 8 red team L1)
                verdict = ("refused", "%s/%s names %d destinations, more than the %d a call may name" % (
                    server, tool, len(dests), T.MAX_DESTS), "bad")
                dests = dests[:T.MAX_DESTS]
            elif cls == "pay":
                # the caller knows the tool pays (the tool broker's map: Copilot's billed tools, J4 item 9): refused on
                # every call in v0, whatever the list says of it, and never proposed
                verdict = ("refused", "%s/%s pays, and paying is never allowed in v0" % (server, tool), "pay")
            elif t is None and self.caps().get("tools") is not None:
                # a tool list signed in a shape the daemon can't read (by the disc's own tools, past the page): every
                # call is refused, and none is gathered for a proposal it couldn't make (round 25 generalist L2)
                # never why: the reason can quote the signed destinations and the owner's own spaces, and this line
                # goes back to the hook and the broker, so to the agent and its model (J9 item 9). The owner's page
                # says why
                verdict = ("refused", "the signed tool list can't be read, so no tool runs until the owner signs "
                           "one that can; the owner is told why on their page", "bad")
            else:
                verdict = T.judge(T.stricter_class(t, server, tool, cls), server, tool, dests)
            row = {"server": server, "tool": tool, "verdict": verdict[0]}
            if refuse is not None:
                row["broker"] = refuse if refuse in T.BROKER_REFUSALS else "other"
            if dests:
                # digests, never the destinations as written (people's addresses), in the signed record (D5; round 8
                # reader L10); the daemon's own state keeps the destinations it has seen, for the owner's pages
                row["to_hmac"] = [self.dest_digest(d) for d in dests]
            if not job and not rid:
                row["job"] = "default"
            if job:
                row["job"] = job
            if verdict[0] == "refused":
                return self._refused(r, row, verdict, server, tool, dests, cls, same=same, extra=extra)
            entry = verdict[1]
            period = "run:" + rid if rid else self.day_period()       # as model limits name a run (reader L3)
            # a broker's call that runs, or asks, keeps what it counted as run: an ask counts its new places when
            # it is made, and gives them back if the broker stops it after the owner allows it (J3 item 7)
            track = {} if isinstance(call_id, str) and verdict[0] in ("ran", "ask") else None
            try:
                self._tool_limits(t, entry, server, tool, dests, r, period, job, same, verdict[0] == "ask",
                                  ask_shared, track=track, track_id=call_id)
            except Paused:
                row["verdict"] = "paused"
                self.k.append_later("calls", "tool", row)
                raise
            pending = None
            if track is not None and verdict[0] == "ran":
                row["call"] = call_id
                self._keep_ran(call_id, dict(track, run=rid, period=None if rid else self.day_period(),
                                             server=server, tool=tool, job=row.get("job"), dests=dests,
                                             cls=cls))
            elif track is not None and track.get("new_dests"):
                # an ask that counted new places: kept until the owner answers (an ask waits ten minutes at most),
                # then moved to what an allowed ask counted, under the ask's own id
                self.s.setdefault("broker_pending", {})[call_id] = {"at": self.clock(),
                                                                     "new_dests": track["new_dests"]}
                self._prune_kept()
                pending = call_id
            self._save()
            self.k.append_later("calls", "tool", row)
            if verdict[0] == "ask":
                out = {"verdict": "ask", "line": "waiting for the owner: %s/%s%s is marked \"ask every time\"." % (
                    server, tool, " to %s" % ", ".join(dests) if dests else "")}
                if pending:
                    out["_pending"] = pending            # the daemon's own: taken off before the answer is sent
                return out
            return {"verdict": "ran", "call": call_id} if track is not None else {"verdict": "ran"}

    RAN_KEPT_S = 900                 # how long what a broker's call counted as run is kept, for it to be stopped
    RAN_KEPT_MAX = 1000

    def _keep_ran(self, call_id, rec):
        kept = self.s.setdefault("broker_ran", {})
        rec["at"] = self.clock()
        kept[call_id] = rec
        self._prune_kept()

    def ran_kept(self, key):
        """What a broker's call that runs (its id, or "ask:" and an allowed ask's) is kept as, while it may still be
        stopped (fifteen minutes): a copy, or None (J4 item 2)."""
        with self.lock:
            self._prune_kept()
            rec = (self.s.get("broker_ran") or {}).get(key) if isinstance(key, str) else None
            return dict(rec) if rec is not None else None

    JUDGED_KEPT_S = 1800             # how long a broker's check judged refused, paused or ask is kept by its id
    JUDGED_KEPT_MAX = 1000

    def judged_keep(self, rid, verdict, ask=None):
        """A broker's check (its request id) judged refused, paused or ask, kept with the gate's own state, so the
        same check asked again, or the broker's stop by that id, gets that verdict back and writes no second row, a
        daemon restart in between included (J22 L4): half an hour, and 1,000 at most."""
        if not (isinstance(rid, str) and verdict in ("refused", "paused", "ask")):
            return
        with self.lock:
            kept = self.s.setdefault("broker_judged", {})
            now = self.clock()
            for k in [k for k, v in kept.items() if not isinstance(v, dict) or
                      v.get("at", 0) < now - self.JUDGED_KEPT_S]:
                kept.pop(k, None)
            for k in list(kept)[:max(0, len(kept) + 1 - self.JUDGED_KEPT_MAX)]:
                kept.pop(k, None)
            kept[rid] = {"at": now, "v": verdict}
            if isinstance(ask, str):
                kept[rid]["ask"] = ask
            self._save()

    def judged(self, rid):
        """What judged_keep kept for rid, within its half hour: {"v", "ask"?}, or None."""
        with self.lock:
            rec = (self.s.get("broker_judged") or {}).get(rid) if isinstance(rid, str) else None
            if not isinstance(rec, dict) or rec.get("at", 0) < self.clock() - self.JUDGED_KEPT_S:
                return None
            return dict(rec)

    def _prune_kept(self):
        """What broker calls counted as run is kept fifteen minutes (and 1,000 at most), an ask's new places until
        it is answered (fifteen minutes at most): past that it counts for good (J3 item 8)."""
        first = self.s.get("dest_first") or {}
        for name in ("broker_ran", "broker_pending"):
            kept = self.s.get(name) or {}
            old = [k for k, v in kept.items() if v.get("at", 0) < self.clock() - self.RAN_KEPT_S]
            old += [k for k in list(kept)[:max(0, len(kept) - len(old) - self.RAN_KEPT_MAX)] if k not in old]
            for k in old:
                for d in kept.pop(k, {}).get("new_dests") or []:
                    if first.get(d) == k:
                        first.pop(d, None)               # past the time it could be stopped: it counts for good

    def broker_stopped(self, key, code, rec=None, ask=None):
        """The tool broker stopped a call after this judged it (ran, or an ask the owner allowed), before it was sent:
        one row naming that call (`call`, or `ask`), verdict stopped, and the run counts it refused, not run: what it
        counted as run (its sends, the outside content it would have brought in, the new places it would have
        reached) is taken back where nothing since counted them too (J2 item 3). The call is never judged again.
        key: the call's id (rec None: what tool_check kept for it), or the ask's own key with rec from the ask. None
        when there's no such call to stop."""
        code = code if isinstance(code, str) and code in T.BROKER_REFUSALS else "other"
        with self.lock:
            self.sound()
            if rec is None:
                self._prune_kept()                       # kept fifteen minutes, and no longer (J3 item 8)
                rec = (self.s.get("broker_ran") or {}).pop(key, None) if isinstance(key, str) else None
            if rec is None:
                return None
            r = self.s["runs"].get(rec["run"]) if rec.get("run") else (self.s.get("free") or {}).get(rec.get("period"))
            first = self.s.get("dest_first") or {}
            seen = self.s.get("dests_seen") or {}
            if r is not None:
                r["tool_refused"] = r.get("tool_refused", 0) + 1
                if rec.get("sends"):
                    r["sends"] = max(0, r.get("sends", 0) - rec["sends"])
                if rec.get("outside") and r.get("outside_from") == key:
                    r.pop("outside", None)               # nothing since brought outside content in
                    r.pop("outside_from", None)
            for d in rec.get("new_dests") or []:
                if first.get(d) == key:                  # no other call has reached it since
                    first.pop(d, None)
                    if isinstance(seen, dict):
                        seen.pop(d, None)
                    if r is not None and d in (r.get("new_dests") or []):
                        r["new_dests"].remove(d)
            row = {"server": rec["server"], "tool": rec["tool"], "verdict": "stopped", "broker": code}
            if ask is not None:
                row["ask"] = ask
            else:
                row["call"] = key
            if rec.get("job"):
                row["job"] = rec["job"]
            self._save()
            self.k.append_later("calls", "tool", row)
            return row

    def _free_run(self):
        """Calls with no run open are held to the per-run tool limits too, counted by the day (round 7 red team M1)."""
        self._roll_free()
        return self.s["free"].setdefault(self.day_period(), {"job": None})

    def _roll_probes(self, day):
        """A past day's counted probes (inside M1): what came after each kind's first row, as one refused-count row."""
        pb = self.s.get("probes")
        if not isinstance(pb, dict):
            return
        for k in [k for k in pb if k != day]:
            old = pb.pop(k) or {}
            c = sum(v for v in old.values() if isinstance(v, int)) - len(old)
            if c > 0:
                self.k.append_later("calls", "refused-count", {"period": k, "count": c, "why": "probe"})

    def _roll_free(self):
        """A past day's counted refusals with no run open go on the record as one row, at the first tool call of a
        later day, in a run or not (round 10 reader L5)."""
        day = self.day_period()
        self._roll_probes(day)
        free = self.s.setdefault("free", {})
        for k in [k for k in free if k != day]:
            old = free.pop(k, None) or {}
            if old.get("refused_counted"):
                self.k.append_later("calls", "refused-count", {"period": k, "count": old["refused_counted"]})

    def _refused(self, r, row, verdict, server, tool, dests, cls, same=None, extra=0):
        full = False
        declined = False
        r["tool_refused"] = r.get("tool_refused", 0) + 1 + extra   # of its tool calls, how many were refused (L16)
        if extra:
            # one report standing for 1 + extra refusals: this one is a row or counted below, the rest counted
            # (the broker's forwarder, outside review M6)
            r["refused_counted"] = r.get("refused_counted", 0) + extra
        seen = r.setdefault("refused_keys", {})
        key = "%s/%s>%s" % (server, tool, ",".join(dests))
        if row.get("broker"):
            key += "#broker:" + row["broker"]           # the broker's reasons are different refusals of one call
        passing = row.get("broker") in T.BROKER_PASSING
        if (passing or row.get("broker") in ("dest", "args")) and isinstance(same, str):
            # another call's input is another call, not this one again (J4 8): a call the broker stopped for its
            # fields or places, made again with another input, is a new refusal, never "refused again" (J13 L4)
            key += "#" + same[:32]
        again = key in seen
        if again or len(seen) >= REFUSED_ROWS:
            # the same refused call again, or past this many in a run: counted, and written once, as the count on
            # the run's row at its end (or the day's, with no run open), never a row each, so a looping agent can't
            # fill the record or slow the gate (round 7 red team M8; round 8 reader M1, M2)
            r["refused_counted"] = r.get("refused_counted", 0) + 1
            self._save()
            if passing:
                # what the broker stopped it for passes (a busy daemon, a list being read again): the agent is told
                # to make it again, never that its line of work ends (J4 item 8), past the run's 50 refusals too (J5
                # item 8)
                return {"verdict": "refused", "line": "refused%s: %s. That passes: make the call again in a "
                        "moment." % (" again" if again else "", verdict[1])}
            if again:
                # said as truly as the first time: only a call that went into a proposal is promised one (r13 M1)
                if seen[key] == 1 and self._in_waiting(server, tool, dests):
                    tail = "; it is in the proposal waiting for the owner now."     # round 15 reader L6
                elif seen[key] == 1 and self._tools_waiting():
                    tail = "; it waits for the next proposal, after the one waiting for the owner now."
                elif seen[key] == 1:
                    tail = "; it is in the proposal the daemon makes %s." % (
                        "at the end of the run" if r.get("job") else "at the next run's end or the digest hour")
                else:
                    tail = ", and it isn't proposed."
                return {"verdict": "refused", "line": "refused again: %s. This line of work ends here%s"
                        % (verdict[1], tail)}
            return {"verdict": "refused", "line": "refused: %s. This run has had %d calls refused: this line of work "
                    "ends here." % (verdict[1], REFUSED_ROWS)}
        if not again:
            seen[key] = 2                                # 2: refused, not in a proposal; 1: in one (round 13 M1)
            if verdict[2] in ("tool", "dest") and cls != "pay" and str(server).lower() not in T.RESERVED and \
                    not any(d.startswith("hook:") for d in dests):
                # a call carrying a "couldn't judge" mark (the broker's keep: its plain place beside the mark) stays
                # refused whatever is added, so none of its places is gathered: the line says it can't be proposed,
                # and nothing of it is (J3 item 9)
                # a server name the list keeps for the daemon's own marks or the broker's server can't be signed, so
                # it is never gathered: it would make the whole proposal one that can't be signed (J3 item 2)
                # paying is never proposed (round 7 M1). A listed tool reached with no place is proposed too: putting
                # it in marks the tool "none", so it runs beside its places (round 23 fix reviewer M1; was r11 L8)
                w = self.s.setdefault("tools_wanted", [])
                have = {(x[0], x[1], x[2]) for x in w}
                self._note_declines()
                for d in (dests or [None]):
                    if self._declined(server, tool, d):
                        declined = True                  # the owner said no this week: not asked again (r24 M1)
                    elif (server, tool, d) in have:
                        seen[key] = 1                    # waiting already, in the next proposal
                    elif d is None or T.plain(d) and "*" not in d:
                        if len(w) >= WANTED_MAX:
                            full = True                  # past what one proposal holds: said, never promised (r13 L1)
                            continue
                        # always proposed as a send: the agent's claim, delete included, is never carried (r12 M1)
                        w.append([server, tool, d, "send"])
                        seen[key] = 1
        self._save()
        row["why"] = verdict[2]
        self.k.append_later("calls", "tool", row)
        if passing:
            line = "refused: %s. That passes: make the call again in a moment." % verdict[1]
        elif verdict[2] in ("pay", "bad", "broker") or cls == "pay":     # never proposed, so never offered (L2)
            line = "refused: %s." % verdict[1]
        elif str(server).lower() in T.RESERVED:
            line = ("refused: %s. A tool list never names a server called %s (the daemon keeps that name for its own "
                    "marks or the tool broker's server), so it can't be proposed." % (verdict[1], server))
        elif full:
            line = ("refused: %s. One proposal of refused calls holds at most %d, and the next one is full, so this "
                    "call isn't in it: propose it in your papers." % (verdict[1], WANTED_MAX))   # r15 L11
        elif declined and seen.get(key) != 1:
            line = ("refused: %s. The owner said no to adding it this week, so it isn't proposed again before %s UTC: "
                    "if the work needs it, say why in your papers." % (verdict[1], dt.datetime.fromtimestamp(max(
                        self._declined(server, tool, d) or 0 for d in (dests or [None])) + DECLINED_S,
                        dt.timezone.utc).strftime("%Y-%m-%d %H:%M")))
        elif any(d.startswith("hook:") for d in dests):
            # the hook's or the broker's mark: where the call acts can't be told from it, so no name the owner could
            # list fits it (J2 item 1)
            line = ("refused: %s. Where it acts can't be told from the call, so it can't be listed or proposed." %
                    verdict[1])
        elif any(not T.plain(d) or "*" in d for d in dests):
            # one the owner couldn't sign is never proposed, and the line says so (round 10 stranger L1)
            line = ("refused: %s. A destination that isn't plain (a . or .. segment, %%, ?, # or escaped "
                    "characters) can't be proposed: name it plainly." % verdict[1])
        elif self._in_waiting(server, tool, dests):
            line = ("refused: %s. It is in the proposal of refused calls waiting for the owner now." % verdict[1])
        elif self._tools_waiting():
            # one proposal waits at a time: this call waits for the next, and the line says so (round 14 reader L2)
            line = ("refused: %s. You can propose it in your papers; a proposal of refused calls is waiting for the "
                    "owner, and this one goes into the next, after it is decided." % verdict[1])
        else:
            line = ("refused: %s. You can propose it in your papers; the daemon puts the calls refused %s into one "
                    "proposal%s." % (verdict[1], "in this run" if r.get("job") else "with no run open",
                                     " at its end" if r.get("job") else
                                     ", at the next run's end or the digest hour, whichever comes first"))
        if declined and seen.get(key) == 1:
            # part of it goes into a proposal, part the owner said no to this week: the line says which (r25 L4)
            line += " Not %s: the owner said no to it this week." % ", ".join(
                d or "the call naming no place" for d in (dests or [None]) if self._declined(server, tool, d))
        return {"verdict": "refused", "line": line}

    def asked_ran(self, server, tool, dests, track_id=None, pending=None, cls=None):
        """An asked call the owner allowed is about to run: a read of outside content marks the run it runs in, as
        any read does when it runs, so sends tighten after it (round 18 red team M3). For track_id (the broker's ask,
        which it may still stop before it is sent), what it marked, and the new places it counted when it asked
        (pending: the id they were kept under), are kept as a ran call's are, fifteen minutes (J3 items 7, 8).
        cls: the class the call was asked with (the broker's map), judged as tool_check judged it, so a send the
        map calls a send is counted as one even where the owner's entry says write (delta review M-1)."""
        with self.lock:
            out = self._asked_ran(server, tool, dests, track_id, cls)
            if track_id is not None:
                pend = (self.s.get("broker_pending") or {}).pop(pending, None) if pending else None
                first = self.s.setdefault("dest_first", {})
                nd = []
                for d in (pend or {}).get("new_dests") or []:
                    if first.get(d) == pending:          # no other call has reached it since it asked
                        first[d] = track_id
                        nd.append(d)
                self._keep_ran(track_id, dict(out, new_dests=nd))
                self._save()
            return out

    def _asked_ran(self, server, tool, dests, track_id=None, cls=None):
        t = self.tools()
        # judged with the class the ask stored, as tool_check judged the call when it asked: else a tool the broker's
        # map calls a send, signed as a write, would be released uncounted past sends_per_run (delta review M-1)
        verdict = T.judge(T.stricter_class(t, server, tool, cls), server, tool, dests)
        rid = self.open_run()
        out = {"run": rid, "period": None if rid else self.day_period(), "server": server, "tool": tool,
               "job": (self.s["runs"][rid].get("job") or None) if rid else "default"}
        if verdict[0] not in ("ran", "ask") or not isinstance(verdict[1], dict):
            return out
        r = self.s["runs"].get(rid) if rid else self._free_run()
        if verdict[1].get("class") == "send":
            # an asked send is counted as the allow releases it, against the same caps as a send that runs unasked:
            # past one, the agent pauses and the call doesn't run (outside review H1, 12 Dec). Kept for a broker's
            # call, so a stop before it is sent takes it back
            lim = T.limits(t)
            job = (r.get("job") if rid else None)
            who = "the %s job" % (job or "default")
            when = "in one run" if job else "today, with no run open"
            period = "run:" + rid if rid else self.day_period()   # as _tool_limits names it
            waived = self.k.waived()
            n = max(1, len(dests or []))
            sends = r.get("sends", 0) + n
            caps = ([(lim["sends_per_run_outside"], "sends_per_run_outside")] if r.get("outside") else []) + \
                [(lim["sends_per_run"], "sends_per_run")]
            for cap, name in caps:
                if sends > cap:
                    self._save()
                    self._limit(waived, job or "default", name, period,
                                "paused: %s reached for a send the owner allowed that would make %d %s%s, over the %d "
                                "%s limit." % (who, sends, when, " after reading outside content" if
                                               name.endswith("outside") else "", cap, name))
            r["sends"] = sends
            out["sends"] = n
            self._save()
        if _brings_outside(t, verdict[1], dests):
            if track_id is not None and not r.get("outside"):
                r["outside_from"] = track_id
                out["outside"] = 1
            else:
                r.pop("outside_from", None)          # brought in by another call too: never taken back
            r["outside"] = 1
            self._save()
        return out

    def _tool_limits(self, t, entry, server, tool, dests, r, period, job, same=None, ask=False, ask_shared=False,
                     track=None, track_id=None):
        """track: a dict this fills with what the call counted as run (sends, outside, new_dests), for a broker's call
        that may still be stopped before it is sent (track_id its id; J2 item 3)."""
        lim = T.limits(t)
        waived = self.k.waived()
        who = "the %s job" % (job or "default")             # a call with no run open is the default job's (D11)
        when = "in one run" if job else "today, with no run open"
        job = job or "default"                           # and its pause row names it (round 8 red team L6)
        # a burst: calls a minute, whatever their class
        now = self.clock()
        # calls before the last lift don't count again: a lift of a burst lets the agent go on (reader M4)
        if getattr(self.k, "lift_seq", 0) != self.s.get("lift_seq_seen"):
            # a lift was recorded since the last call: the burst before it doesn't count again, even for a call that
            # was waiting while the lift was written (round 17 red team L2)
            self.s["tool_times"] = []
            self.s["lift_seq_seen"] = getattr(self.k, "lift_seq", 0)
        mins = [x for x in self.s.setdefault("tool_times", []) if x > now - 60] + [now]
        self.s["tool_times"] = mins
        if len(mins) > lim["calls_per_min"]:
            self._save()
            self._limit(waived, job, "calls_per_min", period, "paused: %s reached for %d tool calls in a minute (this one, which didn't "
                        "run, included; a minute counts across runs), over the %d calls_per_min limit." % (
                            who, len(mins), lim["calls_per_min"]))         # round 11 stranger L5
        if not ask and _brings_outside(t, entry, dests):
            # an asked read hasn't run, so it brings nothing in (round 13 reader L2); a read naming no place (a
            # search) may bring anything in, so it counts (round 13 reader L3)
            # what a read brings in from outside the owner's own space is outside content, marked or not: sends
            # tighten after it (the owner's decision; round 12 reader M2)
            if track is not None and not r.get("outside"):
                r["outside_from"] = track_id             # this call alone brought it in, so far
                track["outside"] = 1
            else:
                r.pop("outside_from", None)              # another call brought it in too: never taken back
            r["outside"] = 1
        if ask and not ask_shared:
            # each ask made buzzes the owner: more than a few a run is a loop, and pauses instead (round 7 red team
            # M7). The same call again while its ask waits shares it and isn't another (reader M5); an ask closed and
            # asked again is another (round 10 red team M1). Only asks made are counted: the call that pauses
            # instead isn't one (round 10 reader L2)
            n = r.get("asks", 0)
            if n >= lim["asks_per_run"]:
                self._save()
                # never waived by a lift: it is the only bound on the owner's phone buzzing (round 8 red team L5); its
                # pause names no period, so no surface says a lift lets it go past (reader M5)
                line = ("paused: %s reached for a %s ask %s, over the %d asks_per_run limit (this one, which "
                        "didn't ask, included)." % (who, _nth(n + 1), when, lim["asks_per_run"]))
                tl = T.readable(self.caps().get("tools"))
                if not (isinstance(tl, dict) and "asks_per_run" in (tl.get("limits") or {})):
                    line = line.rstrip(".") + " (a default the daemon holds: you haven't signed it)."   # r18 L2
                self._pause(job, line, "asks_per_run", None)
        # a repeat is the same call with the same input (its digest, from the hook or the broker): reading a hundred
        # issues of one repo is work, the same request a hundred times is a loop
        if same:
            key = "%s/%s>%s#%s" % (server, tool, ",".join(dests), same)
            rep = r.setdefault("repeats", {})
            if key not in rep and len(rep) >= 2000:
                rep.pop(next(iter(rep)))                 # bounded: the least recent key goes
            if key in rep:
                rep[key] = rep.pop(key)                  # counted again: moved to the end, so a loop's key stays (r14 L3)
            rep[key] = rep.get(key, 0) + 1
            if rep[key] > lim["repeats_per_run"]:
                self._save()
                self._limit(waived, job, "repeats_per_run", period, "paused: %s called %s/%s %d times %s, over the "
                            "%d repeats_per_run limit." % (who, server, tool, rep[key], when, lim["repeats_per_run"]))
        if entry["class"] == "send" and not ask:
            # a send that asks the owner is counted when the owner's allow releases it (_asked_ran; outside review H1)
            # counted only once it runs: a send that pauses isn't sent, so the next line says the true count and
            # the run's limit isn't reached early (round 26 generalist L1)
            sends = r.get("sends", 0) + max(1, len(dests))
            # after outside content both hold: the tighter one first, and the run's own after it, so a lift of the
            # tighter one waives that one only and the run's limit still holds (round 25 generalist M1)
            caps = ([(lim["sends_per_run_outside"], "sends_per_run_outside")] if r.get("outside") else []) + \
                [(lim["sends_per_run"], "sends_per_run")]
            for cap, name in caps:
                if sends > cap:
                    self._save()
                    self._limit(waived, job, name, period, "paused: %s reached for a send that would make %d %s%s, "
                                "over the %d %s limit." % (who, sends, when, " after reading outside content" if
                                                          name.endswith("outside") else "", cap, name))
            r["sends"] = sends
            if track is not None:
                track["sends"] = max(1, len(dests))
        seen = self.s.setdefault("dests_seen", {})
        if isinstance(seen, list):
            seen = self.s["dests_seen"] = dict.fromkeys(seen, 1)
        # reading is how an agent finds things: a run of new places read is its job, never a burst; new places
        # written to, sent to or deleted from are
        if len(seen) > 20000:                            # bounded: the oldest half goes (round 12 red team L3)
            for k in list(seen)[:10000]:
                del seen[k]
        first = self.s.get("dest_first") or {}
        # a path in a repo counts at its repo: six new files pushed are one new place (J11 item 1)
        counted = list(dict.fromkeys(T.counted_place(x) for x in (dests or [])))
        for d in (counted if entry["class"] != "read" else []):
            if d in seen and first.get(d):
                first.pop(d, None)                       # reached again: never taken back when the first is stopped
            if d not in seen:
                seen[d] = 1
                if track is not None:
                    track.setdefault("new_dests", []).append(d)
                    self.s.setdefault("dest_first", {})[d] = track_id
                nd = r.setdefault("new_dests", [])
                nd.append(d)
                if len(nd) > lim["new_dests_per_run"]:
                    self._save()
                    self._limit(waived, job, "new_dests_per_run", period, "paused: %s reached %d destinations it had "
                                "never reached before %s, over the %d new_dests_per_run limit." % (
                                    who, len(nd), when, lim["new_dests_per_run"]))
        if ask and not ask_shared:
            r["asks"] = r.get("asks", 0) + 1             # counted once no other limit paused it (round 17 reader L1)

    def _in_waiting(self, server, tool, dests):
        """True if every destination of this call is in the tools proposal waiting for the owner (round 15 L6)."""
        if not self._tools_waiting():
            return False
        waiting = [x[:3] for x in (self.s.get("proposed_tools") or {}).get(self.s.get("tools_proposed")) or []]
        return all([server, tool, d] in waiting for d in (dests or [None]))

    def _tools_waiting(self):
        """True while a tools proposal waits for the owner (or is accepted and not yet put in): one at a time."""
        prev = self.s.get("tools_proposed")
        if not prev:
            return False
        st = next((p for p in self.k.proposals() if p["id"] == prev), None)
        return st is not None and (st["status"] == "waiting" or st["status"] == "accepted" and not self._carried(prev))

    def _note_declines(self):
        """A tools proposal the owner said no to, by declining it or by closing it accepted with nothing put in: what
        it named isn't proposed again for a week, so one refused tool never comes back to the owner after every run
        (round 24 generalist M1; the close: round 25 fix reviewer M1). A tool the list didn't have rests whole, at
        any place (r25 L4). Noted once per proposal; rests past their week are dropped (r25 L8)."""
        dec = self.s.setdefault("tools_declined", {})
        for k in [k for k, t in dec.items() if self.clock() - t >= DECLINED_S]:
            dec.pop(k)
        prev = self.s.get("tools_proposed")
        if not prev or prev in (self.s.get("declines_noted") or []):
            return
        st = next((p for p in self.k.proposals() if p["id"] == prev), None)
        if st is None:
            return
        closed = None
        if st["status"] == "accepted" and not any(
                r["type"] == "change" and r["data"].get("growth") == prev for r in self.k.rows("lock")):
            closed = next((r for r in self.k.rows("daemon") if r["type"] == "closed" and
                           r["data"].get("growth") == prev), None)
            if closed is not None and closed["data"].get("cant"):
                closed = None                            # closed because it couldn't be put in: not a no (r26 L6)
        if st["status"] != "declined" and closed is None:
            return
        # the week runs from the owner's no, never from when the daemon next looks (round 26 fix reviewer L2)
        when = _epoch(st.get("decided_at") if closed is None else closed.get("time"), self.clock())
        try:
            cur = T.readable(jcs.loads(self.k.P().read("lock/caps.json")).get("tools")) or {}
        except Exception:
            cur = {}
        for x in (self.s.get("proposed_tools") or {}).get(prev) or []:
            dec["%s/%s>%s" % (x[0], x[1], x[2] or "")] = when
            if x[1] not in ((cur.get("servers") or {}).get(x[0]) or {}):
                dec["%s/%s>*" % (x[0], x[1])] = when
        self.s["declines_noted"] = (self.s.get("declines_noted") or [])[-20:] + [prev]

    def _declined(self, server, tool, to):
        """When the owner said no to this call's tool and place (or to the tool, if it wasn't listed), if within the
        last week; else None."""
        dec = self.s.get("tools_declined") or {}
        t = dec.get("%s/%s>%s" % (server, tool, to or ""))
        if t is None and tool not in (((self.tools() or {}).get("servers") or {}).get(server) or {}):
            t = dec.get("%s/%s>*" % (server, tool))      # the whole tool rests only while it isn't listed (r26 L3)
        return t if t is not None and self.clock() - t < DECLINED_S else None

    def _maybe_propose_tools(self):
        """The calls refused since the last tool proposal, as one proposal (D17): made at a run's end, when none is
        waiting. With no tool list yet, it proposes the whole list in one go."""
        self._note_declines()
        w = [x for x in (self.s.get("tools_wanted") or []) if not self._declined(x[0], x[1], x[2])]
        self.s["tools_wanted"] = w
        if not w:
            return None
        prev = self.s.get("tools_proposed")
        if prev:
            st = next((p for p in self.k.proposals() if p["id"] == prev), None)
            if st is not None and (st["status"] == "waiting" or st["status"] == "accepted" and not self._carried(prev)):
                return None                              # one at a time: the refused calls wait with the next
        stored = jcs.loads(self.k.P().read("lock/caps.json"))
        cur = T.readable(stored.get("tools"))
        if stored.get("tools") is not None and cur is None:
            return None                                  # an unreadable list: nothing proposed over it (r26 L5)
        wanted = [tuple(x) for x in w]
        # only what the list doesn't already cover: a destination inside a pattern isn't proposed again (reader L8)
        wanted = [x for x in wanted if T.judge(cur, x[0], x[1], [x[2]] if x[2] else [])[0] == "refused"
                  and (not x[2] or T.plain(x[2]) and "*" not in x[2])]
        # a write at a path inside a GitHub repo is proposed at the path's folder, never the bare repo (J8 item 7)
        wanted = list(dict.fromkeys((x[0], x[1], T.proposed_place(x[0], x[1], x[2]), x[3]) for x in wanted))
        wanted = [x for x in wanted if T.add_wanted(cur, [x]) != cur]
        # an entry that can't be signed is dropped on its own, never the whole batch with it (J3 item 2)
        wanted = [x for x in wanted if not caps_problem(dict(stored, tools=T.add_wanted(cur, [x])))]
        # (and only what adds something: the summary counts what changes, stranger L3)       # one that can't be signed is never named in it
        new = dict(stored, tools=T.add_wanted(cur, wanted))
        if not wanted or caps_problem(new) or new.get("tools") == cur:
            # what can't be signed, or adds nothing, is let go: it never blocks the proposals after it (round 7 M6)
            self.s["tools_wanted"] = []
            self._save()
            return None
        pid = "tools-%d-%s" % (int(self.clock()), os.urandom(3).hex())   # never guessable by the agent (L4)
        # the proposal names each destination by a keyed digest, never as written: the destinations go into the
        # signed record only when the owner puts them in, in the limits they sign (round 9 reader L4); the owner's
        # pages show them in full from the daemon's state
        lines = ["The daemon proposes adding to the agent's tool list what it reached for and was refused. Accepting "
                 "says yes; putting it in, with your signature, writes them into the limits.", ""]
        for sv, n, to, _c in wanted:
            # a call naming no place says so: putting it in lets the tool run with none (round 24 fix reviewer L2)
            lines.append("- %s/%s%s" % (sv, n, " to destination %s" % self.dest_digest(to)[:16] if to else
                                        " with no place named (it may then run naming none, asking first where the tool has an ask list)"))
        with self.k.writing():
            P = self.k.P()
            P.propose(pid, ("\n".join(lines) + "\n").encode(), "caps", fmt.now())
            self.k.commit(P)
        self.s["tools_proposed"] = pid
        self.s.setdefault("proposed_tools", {})[pid] = [list(x) for x in wanted]
        self.s.setdefault("summaries", {})[pid] = T.summary_of(wanted)
        self.s["tools_wanted"] = []
        self._save()
        return pid

    def dest_digest(self, d):
        """A destination as the signed record names it: HMAC-SHA256 under a key the daemon keeps in its own state,
        never in the disc, so an address can't be found by guessing it against an exported record (round 9 L4)."""
        import hashlib
        import hmac
        k = self.s.get("dest_key")
        if not k:
            k = self.s["dest_key"] = os.urandom(32).hex()
            self._save()
        return hmac.new(bytes.fromhex(k), d.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()

    def tools_job(self, pid):
        return pid is not None and pid == self.s.get("tools_proposed")

    def check(self, model, max_tokens, deadline=None):
        """Before a call the door forwards: a hold id if it may go (the call and a hold on spend are counted until
        settle() or release()), else Paused, with the latch set. deadline: when the door stops waiting (a clock
        time, time.time()): past it, nothing is held, since the door has refused the call already (round 19 M4)."""
        with self.lock:
            self._expire_holds()
            rid = self.open_run()
            r = self.s["runs"][rid] if rid else None
            if r is not None:
                r.setdefault("id", rid)
            job = r["job"] if r else "default"
            hold = self.hold_for(job)
            self._check(job, r, model, max_tokens, hold, door=True)
            if deadline is not None and time.time() > deadline:
                raise Late("refused: the daemon was busy past the time the door waits; nothing was held or counted, "
                           "and the door refused the call already.")
            hid = os.urandom(8).hex()
            self.s["holds"][hid] = {"t": self.clock(), "usd": hold, "rid": rid, "job": job, "model": label(model)}
            self._save()
            return hid

    def hold_for(self, job):
        """What a call in flight holds: call_hold_cents, or more, the p95 of what the job's last calls cost, so calls
        sent together pass a limit by at most what the calls in flight cost past their holds (round 3 M2)."""
        base = self.caps().get("call_hold_cents", CALL_HOLD_CENTS) / 100
        recent = self.s.get("call_costs", {}).get(job) or []
        return round(max(base, p95(recent)) if recent else base, 6)

    def _seen_cost(self, job, usd):
        cc = self.s.setdefault("call_costs", {}).setdefault(job, [])
        cc.append(round(float(usd), 6))
        del cc[:-50]

    def settle(self, hid, usd, out_tokens=None, cut=None):
        """After a reply: the hold becomes what the reply cost (0 for an error reply: still a call). A reply longer
        than the reply limit (a call that named no limit, say) pauses, with the measured number (H3). A reply that
        comes after its hold expired adds what it cost beyond the hold already counted (M2). usd None: no reply was
        read, so the call counts at its hold. cut: the door cut the reply (too big, too slow): it counts at least its
        hold and pauses, its length unknown (round 3 H1)."""
        with self.lock:
            h = self.s.setdefault("holds", {}).get(hid)
            if usd is None or cut:
                usd = max(h["usd"] if h else 0.0, float(usd or 0.0))
            if cut and h is not None:
                self.s["holds"].pop(hid)
                self._count(h, usd)
                self._pause(h["job"], "paused: the door cut the %s job's reply (%s), so it can't be held to the %d "
                            "reply limit; it counts as US$%.2f." % (
                                h["job"], _cut_said(cut),
                                self.caps()["reply_tokens"], usd), note=True)
            h = self.s["holds"].pop(hid, None)
            if h is None:
                late = self.s.setdefault("expired", {}).pop(hid, None)
                if late is not None and usd > late["usd"]:
                    self.s["usage"].append({"t": self.clock(), "usd": float(usd) - late["usd"], "calls": 0,
                                            "job": late["job"]})
                    r = self.s["runs"].get(late.get("rid") or "")
                    if r is not None:
                        r["usd"] = round(r["usd"] + float(usd) - late["usd"], 6)
                    self._save()
                return
            self._count(h, usd)
            if usd > 0:
                self._seen_cost(h["job"], usd)
            c = self.caps()
            if isinstance(out_tokens, int) and out_tokens > c["reply_tokens"]:
                self._pause(h["job"], "paused: the %s job got a reply of %d output tokens, over the %d reply limit."
                            % (h["job"], out_tokens, c["reply_tokens"]), note=True)

    def release(self, hid):
        """The call never left the door: nothing is counted."""
        with self.lock:
            if self.s.setdefault("holds", {}).pop(hid, None) is not None:
                self._save()

    def _count(self, h, usd, at=None):
        # every model call the door made with its key is a row of the calls log, as every tool call is (inside H2):
        # the model, the job and what it cost; never what was asked or answered
        self.k.append_later("calls", "model", {"model": h.get("model") or "-", "verdict": "ran", "job": h["job"],
                                               "usd_micros": int(round(float(usd) * 1e6))})
        r = self.s["runs"].get(h["rid"]) if h.get("rid") else None
        if r is not None:
            r["usd"] = round(r["usd"] + float(usd), 6)
            r["calls"] += 1
        self.s["usage"].append({"t": self.clock() if at is None else at, "usd": float(usd), "calls": 1,
                                "job": h["job"]})
        cut = self._month_start() - 40 * 86400              # only this month and the last are ever read (round 3 L12)
        if self.s["usage"] and self.s["usage"][0]["t"] < cut:
            self.s["usage"] = [u for u in self.s["usage"] if u["t"] >= cut]
        self._save()

    def expire(self):
        with self.lock:
            self._expire_holds()

    def _expire_holds(self):
        """A hold never settled (the door died with the call in flight) counts as spent, at its hold."""
        for hid, h in list(self.s.setdefault("holds", {}).items()):
            if self.clock() - h["t"] > HOLD_S:
                self.s["holds"].pop(hid)
                self._count(h, h["usd"], at=h["t"])     # counted when the call went out, not when noticed (L13)
                self.s.setdefault("expired", {})[hid] = dict(h, at=self.clock())
        ex = self.s.setdefault("expired", {})
        for hid, h in sorted(ex.items(), key=lambda x: x[1]["at"])[:-1000]:
            ex.pop(hid)
        for hid, h in list(ex.items()):
            if self.clock() - h["at"] > 7 * 86400:
                ex.pop(hid)

    # ------------------------------------------------------------------ learning
    def learning_job(self, pid):
        """The job a learning proposal the daemon made is for, or None if pid is not one of those."""
        return next((j for j, x in self.s.get("proposed", {}).items() if x == pid), None)

    def _carried(self, pid):
        """Put in (a change names it), or closed by the owner with nothing put in (round 5 M2)."""
        return any(r["type"] == "change" and r["data"].get("growth") == pid for r in self.k.rows("lock")) or \
            any(r["type"] == "closed" and r["data"].get("growth") == pid for r in self.k.rows("daemon"))

    @staticmethod
    def _learn(done):
        return {"run_cents": int(max(FLOORS["run_cents"], math.ceil(3 * 100 * p95([r["usd"] for r in done])))),
                "run_calls": int(max(FLOORS["run_calls"], 3 * p95([r["calls"] for r in done]))),
                "run_s": int(max(FLOORS["run_s"], 3 * p95([r["end"] - r["start"] for r in done])))}

    def learned(self, job):
        """The run limits the job's recent runs suggest (the learning rule, max(floor, 3 x p95)), proposing nothing:
        shown when pauses come too often (D19). None until it has LEARN_RUNS runs that made a call."""
        done = sorted((r for r in self.s["runs"].values() if r["job"] == job and r["end"] is not None and r["calls"] > 0),
                      key=lambda r: r["start"])[-20:]
        return self._learn(done) if len(done) >= LEARN_RUNS else None

    def _maybe_propose(self, job):
        lim, learning, models = self.job_caps(job)
        if not learning:
            return None
        since = 0
        prev = self.s["proposed"].get(job)
        if prev:
            st = next((p for p in self.k.proposals() if p["id"] == prev), None)
            if st is not None and (st["status"] == "waiting" or st["status"] == "accepted" and not self._carried(prev)):
                return None                              # one at a time: waiting, or accepted and not yet put in
            # declined, or put in and the job is learning again: the daemon asks again from runs after that (M4)
            since = fmt.time_seconds(st["decided_at"]) if st and st.get("decided_at") else 0
        # runs that made no call say nothing about what the job needs: they don't count (round 3 stranger L8)
        done = [r for r in self.s["runs"].values() if r["job"] == job and r["end"] is not None and r["start"] >= since
                and r["calls"] > 0]
        if len(done) < LEARN_RUNS:
            return None
        want = self._learn(done)
        stored = jcs.loads(self.k.P().read("lock/caps.json"))
        jobs = dict(stored.get("jobs") or {})
        entry = dict(jobs.get(job) or {})
        entry.update(want)
        jobs[job] = entry
        new = dict(stored, jobs=jobs)
        pid = "limits-%s-%d-%s" % (job, int(self.clock()), os.urandom(3).hex())
        text = jcs.dumps(new)
        with self.k.writing():                          # the keeper's lock and its guard: no other write interleaves
            P = self.k.P()
            P.propose(pid, text, "caps", fmt.now())
            self.k.commit(P)
        self.s["proposed"][job] = pid
        self._save()
        return pid


def _brings_outside(t, entry, dests):
    """What a read brings in from outside the owner's own space is outside content, marked or not: a tool marked
    outside, a read of anything, a read naming no place (a search), or a read of a place outside the owner's space."""
    return bool(entry.get("outside") or entry.get("class") == "read" and (
        entry.get("any") or not dests or any(not T.inside_own(t, d) for d in dests)))


def _nth(n):
    """1st, 2nd, 3rd, 4th, 11th, 21st (round 18 stranger L10)."""
    return "%d%s" % (n, "th" if 10 <= n % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th"))
