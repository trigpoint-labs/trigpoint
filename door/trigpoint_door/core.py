# SPDX-License-Identifier: Apache-2.0
"""The door's brain: keys, the log, the latch, lineage, the sensor per job tree, envelopes, the brain gate, alerts.

Lanes (from the path /a/<agent>/<lane>/v1/...):
  main      the agent's own conversations          -> fed to the sensor
  sub       sub-agents                             -> fed to the sensor, in the parent's tree (lineage finds it)
  cron_<id> a scheduled job                        -> fed to the sensor, its own tree; a job-scope pause
  aux       the harness's side calls (titles, compression, vision) -> logged, not fed
  review    the harness's background review        -> logged, not fed (the 10 Nov confound, solved by address)
A pause is held per agent key (scope "agent") or per job (scope "job:<id>"). Never per session.

What trips the latch: a sensor pause; an envelope spent; a second seat on a live pass; a break in the chain; the
model that answered is not the sealed brain; the sealed probes fail; a brain record that changed without a seal.
"""
import json, math, os, re, threading, time
from collections import defaultdict
from threading import local as thread_local

from . import lift as liftmod
from . import wire_openai, wire_anthropic, wire_responses, wire_bedrock, brain as brainmod
from .lineage import Lineage
from .daemon_link import DaemonLink
from . import peer as peermod
from .progress import DoorSensor, JobRules, Envelopes, WRITE_TOOLS, path_of
from .store import EventLog, load_or_make_key, sha256_hex
from trigpoint_door.sensor import h as ks_h, normalise_result

LANE_RE = re.compile(r"^(main|sub|aux|review|cron_[A-Za-z0-9_-]{1,64})$")
FED_LANES = ("main", "sub")
REFUSAL_ROWS, REFUSAL_WINDOW = 20, 10.0     # refusal rows per agent per window (B49)
REPORT_KEYS, REPORT_BATCH, REPORT_EVERY_S = 256, 64, 1.0   # the door's refusals told to the daemon (inside H2)
CONV_MAX, CONV_IDLE_S = 200, 86400.0        # conversations kept per agent, and dropped after this long idle (SP9 D2, D5)
WIRES = {"openai": wire_openai, "anthropic": wire_anthropic, "responses": wire_responses, "bedrock": wire_bedrock}
PAUSE_TEXT = ("[trigpoint-door] This agent is paused by its operator's sensor. Nothing was sent to the model. "
              "Stop here and wait. Pause id {pid}. Reason: {reason}.")
DAEMON_REFUSED_TEXT = ("[trigpoint] The door did not send this call to the model. {line} Wait for the owner; asking "
                       "again changes nothing.")
CALL_REFUSED_TEXT = ("[trigpoint-door] The door did not send this call to the model: {why}. Nothing else is paused. "
                     "Ask your operator if this is unexpected.")
ALERT_SLOTS = (0, 900, 3600, 21600)
# a row's ts is the clock rounded to the millisecond, so up to half a millisecond ahead of it: a pause's first alert,
# sent straight after the pause row is written, is due by then (P13), not one alert tick later
TS_ROUNDING_S = 0.001


NORM_TEXT_MAX, NORM_VALUES_MAX = 64 * 1024, 64     # the door's bound on normalising one result (SP9 D8)
NORM_REQUEST_BUDGET = 1024 * 1024                  # text normalised per request in all; past it, hashed as it is (SP11 F12)
PEND_MAX, PEND_ARGS_MAX = 256, 64 * 1024
ANSWERED_MAX = 4096                                 # result ids per agent already counted: re-sent history is skipped (PL2)            # pending calls per conversation, and stored argument size (SP11 F11)


def result_hash(text, args):
    """The result's hash with its argument values removed (the sensor's normalise_result), bounded: at most the first
    64 KiB of text, with at most the 64 longest values; the rest of the text is hashed as it is. A result within the
    bounds hashes exactly as before (SP9 D8). The unbounded path is taken only when the walk finished under its cap;
    the walk is iterative, and a RecursionError in the sensor's walk falls back to the bounded path (SP10 E1)."""
    text = text if isinstance(text, str) else json.dumps(text, sort_keys=True, default=str)
    vals, stack, seen = [], [args], 0
    while stack:
        seen += 1
        if seen > 4096 or len(vals) >= 4096:
            break
        x = stack.pop()
        if isinstance(x, dict):
            stack.extend(x.values())
        elif isinstance(x, (list, tuple)):
            stack.extend(x)
        elif x is not None and not isinstance(x, bool):
            v = str(x)
            if len(v) >= 3:
                vals.append(v)
    finished = not stack
    uniq = sorted(set(vals), key=len, reverse=True)
    if finished and len(text) <= NORM_TEXT_MAX and len(uniq) <= NORM_VALUES_MAX:
        try:
            return ks_h(normalise_result(text, args))
        except RecursionError:
            pass
    head = text[:NORM_TEXT_MAX]
    for v in uniq[:NORM_VALUES_MAX]:
        head = head.replace(v, "\u2400")
    return ks_h(head, sha256_hex(text[NORM_TEXT_MAX:].encode("utf-8", "replace")) if len(text) > NORM_TEXT_MAX else "")


# A harness's own note appended to a tool result, in a form we know (PL1). Hermes adds this from the third repeat of a
# failing call, with a count that changes every time: left in, every result hashes differently.
# Hermes appends two: "[Tool loop warning: ...]" and "[hermes note: this is the Nth consecutive identical call ...]".
HARNESS_NOTES = (re.compile(r"\n\n\[Tool loop warning: [^\n]*\]\s*\Z"),
                 re.compile(r"\n\n\[hermes note: [^\n]*\]\s*\Z"))


def strip_harness_note(text):
    """The text with a trailing run of known harness notes removed (each anchored at the end, in any order)."""
    if not isinstance(text, str) or "\n\n[" not in text[-8192:]:
        return text
    for _ in range(4):
        for rx in HARNESS_NOTES:
            m = rx.search(text, max(0, len(text) - 8192))
            if m:
                text = text[:m.start()]
                break
        else:
            return text
    return text


def result_ok(text):
    """Generic card rule: does a tool result read as a failure? A leading JSON object is read even when text follows it
    (a harness's note), and not_found: true counts as a failure (PL1)."""
    t = (text or "").lstrip()
    if t[:6].lower() == "error:" or t[:5] == "Error":
        return False
    if t.startswith("{") and len(t) < 1024 * 1024:            # JSON is parsed only under 1 MiB (SP9 D8)
        try:
            j, _ = json.JSONDecoder().raw_decode(t)
            if isinstance(j, dict) and (j.get("error") or j.get("success") is False or j.get("ok") is False
                                        or j.get("not_found") is True):
                return False
        except Exception:
            pass
    return True


class Door:
    def __init__(self, cfg):
        self.cfg = cfg
        self.dir = cfg["dir"]
        os.makedirs(os.path.join(self.dir, "keys"), mode=0o700, exist_ok=True)
        self.chain_key = load_or_make_key(os.path.join(self.dir, "keys", "chain.key"))
        self.lift_key = load_or_make_key(os.path.join(self.dir, "keys", "lift.key"))
        self.log = EventLog(os.path.join(self.dir, "log"), self.chain_key, fsync=cfg.get("fsync", True))
        self.mode = cfg.get("mode", "watch")            # "watch" or "pause"
        self.sensor_mode = cfg.get("sensor_mode", self.mode)  # the sensor can stay in watch while hard limits pause
        self.test_mode = bool(cfg.get("test_mode"))
        self.sensor_cfg = cfg.get("sensor", {})
        self.run_gap_s = float(cfg.get("run_gap_s", 600))
        self.lock = threading.RLock()
        self.sensors = {}                                # (agent, tree) -> DoorSensor
        self.calls = defaultdict(dict)                   # (agent, conv) -> {call_id: (tool, sig, args)}
        self.call_ids = {}                               # (agent, call_id) -> conv: where a pending call is held (PL2)
        self.answered = defaultdict(dict)                # agent -> {result id: None}, most recent ANSWERED_MAX (PL2)
        self.seen_progress = defaultdict(set)            # (agent, tree) -> keys credited this run
        self.active = {}                                 # pause_id -> {"agent", "scope", "ts", "reason"}
        self.used_nonces = set()
        self.would = set()                               # (agent, key) in watch mode already reported
        self.alerts_sent = defaultdict(set)              # pause_id -> {slot}
        self.acked = set()
        self.lineage = Lineage(seat_idle_s=float(cfg.get("seat_idle_s", 1800)))
        # One live seat per OS process, named by the root-owned peer helper (trigpoint-peerd). "addr" keeps the old
        # fingerprint (address, user agent, x-stack-body) for installs without the helper.
        self.seat_by = cfg.get("seat_by", "addr")
        self.peer_sock = cfg.get("peer_sock", "/run/trigpoint-peer/peer.sock")
        self.peer_timeout = float(cfg.get("peer_timeout_s", 0.2))
        self._peer_warned = 0.0
        self._peer_refusals = {}                         # agent -> {"n", "pending", "last"}
        self._unverifiable = {}                          # agent -> the last 4 probe runs: exact probes unanswered?
        self.env = Envelopes(cfg)
        self.seals = {}                                  # agent -> last sealed brain hash
        self.body_seals = {}                             # agent -> {"hash", "seal"}: the harness, as last sealed
        self.probe_base = {}                             # (agent, brain hash) -> baseline results
        self.observed = defaultdict(set)                 # agent -> models seen answering
        self.alert_sink = cfg.get("alert_sink") or os.path.join(self.dir, "alerts_out.jsonl")
        # the Trigpoint daemon, which holds the owner's limits: asked before every call, told after every paid reply
        self.link = DaemonLink(cfg["daemon"], self.dir) if cfg.get("daemon") else None
        # the door's own refusals, told to the daemon in batches, so they reach the record (inside H2): distinct ones
        # with their counts, at most REPORT_KEYS waiting; past that, and while the daemon can't be reached, counted
        self._rep, self._rep_lost, self._rep_lock = {}, 0, threading.Lock()
        self._rep_event, self._rep_thread = threading.Event(), None
        self._tl = thread_local()                        # the daemon's hold for the call this thread is handling
        self._daemon_holds = {}                          # fid -> the daemon's hold, settled by the reply
        self._replay()
        self.log.append("-", "process_start", mode=self.mode, sensor_mode=self.sensor_mode, test_mode=self.test_mode,
                        log_clean=self.log.opened_clean, log_problem=self.log.open_problem,
                        code=self.code_hash(), version="0.1.0")
        if not self.log.opened_clean:
            # a break in the chain is itself a reason to stop every agent this door serves
            for agent in cfg.get("agents", {}):
                self.pause(agent, "agent", "the event log failed its check: " + str(self.log.open_problem))
        self._check_brains_at_start()

    # ------------------------------------------------------------------ helpers
    def code_hash(self):
        here = os.path.dirname(os.path.abspath(__file__))
        parts = []
        for root in (here,):
            for n in sorted(os.listdir(root)):
                if n.endswith(".py"):
                    with open(os.path.join(root, n), "rb") as f:
                        parts.append(n + ":" + sha256_hex(f.read()))
        return sha256_hex("|".join(parts).encode())[:16]

    def sensor(self, agent, tree):
        k = (agent, tree)
        if k not in self.sensors:
            seen = self.__dict__.setdefault("_sensor_seen", {})
            mine = [(seen.get(x, 0.0), x) for x in self.sensors if x[0] == agent]
            if len(mine) >= CONV_MAX:                 # room for the new one: the agent's oldest go first (SP9 D5)
                mine.sort()
                for _, x in mine[:len(mine) - CONV_MAX + 1]:
                    self.sensors.pop(x, None); seen.pop(x, None)
            self.sensors[k] = DoorSensor(**self.sensor_cfg)
        self.__dict__.setdefault("_sensor_seen", {})[k] = time.time()
        return self.sensors[k]

    def _prune_tables(self, t, only=None):
        """Conversations (with their pending calls, aliases and Claude Code agent ids) and sensors are kept per agent
        up to CONV_MAX, and dropped after CONV_IDLE_S idle: no table grows without bound however many conversations a
        caller makes up (SP9 D2, D5). only: prune just this agent."""
        L = self.lineage
        per = {}
        for (a, c), st in L.convs.items():
            if only is None or a == only:
                per.setdefault(a, []).append((st.get("t") or 0.0, c))
        for a, items in per.items():
            items.sort()
            drop = [c for tt, c in items if t - tt > CONV_IDLE_S]
            keep = [c for tt, c in items if t - tt <= CONV_IDLE_S]
            if len(keep) > CONV_MAX:
                drop += keep[:len(keep) - CONV_MAX]
            for c in drop:
                L.convs.pop((a, c), None)
                for cid in self.calls.pop((a, c), {}) or {}:
                    self.call_ids.pop((a, cid), None)
        live = {}
        for (a, c), st in L.convs.items():
            if only is None or a == only:
                live.setdefault(a, set()).add(c)
                if st.get("tree"):
                    live.setdefault(("tree", a), set()).add(st["tree"])
        for k in [k for k in L.alias if (only is None or k[0] == only) and L.alias[k] not in live.get(k[0], ())]:
            L.alias.pop(k, None)
        for k in [k for k in L.cc_trees if (only is None or k[0] == only) and L.cc_trees[k] not in live.get(("tree", k[0]), ())]:
            L.cc_trees.pop(k, None)
        for tbl in (L.alias, L.cc_trees):                 # and never more than CONV_MAX each, oldest first (dicts keep order)
            cnt = {}
            for k in list(tbl):
                if only is None or k[0] == only:
                    cnt[k[0]] = cnt.get(k[0], 0) + 1
            for a, n in cnt.items():
                if n > CONV_MAX:
                    for k in [k for k in tbl if k[0] == a][:n - CONV_MAX]:
                        tbl.pop(k, None)
        seen = self.__dict__.setdefault("_sensor_seen", {})
        now = time.time()
        per = {}
        for k in list(self.sensors):
            if only is None or k[0] == only:
                per.setdefault(k[0], []).append((seen.get(k, now), k))
        for a, items in per.items():
            items.sort()
            drop = [k for tt, k in items if now - tt > CONV_IDLE_S]
            keep = [k for tt, k in items if now - tt <= CONV_IDLE_S]
            if len(keep) > CONV_MAX:
                drop += keep[:len(keep) - CONV_MAX]
            for k in drop:
                self.sensors.pop(k, None); seen.pop(k, None)

    def job_of(self, tree):
        return tree[5:] if tree.startswith("cron_") else "default"

    def rules(self, agent, tree):
        return JobRules(self.env.job_cfg(agent, self.job_of(tree)))

    def agent_cfg(self, agent):
        return (self.cfg.get("agents") or {}).get(agent) or {}

    # ------------------------------------------------------------------ replay
    def _replay(self):
        self.log.verify_stream(self._replay_row)      # one row at a time: the log is never held whole (B49)
        self.__dict__.setdefault("_held", {}).clear()   # calls in flight when the door stopped stay counted (SP9 D6)

    def _replay_row(self, r):
        if True:
            t = r.get("type")
            if t == "response" and r.get("settles"):
                st = r.get("status")
                self._release(r["settles"], keep_call=not (isinstance(st, int) and 200 <= st < 300))           # the reservation goes; the response's own cost follows below
            if t == "sev":
                s = self.sensor(r["agent"], r["tree"])
                if r.get("pk"):
                    s.progress_kind = r["pk"]
                s.observe(dict(r["ev"]))
            elif t == "pause":
                self.active[r["pause_id"]] = {"agent": r["agent"], "scope": r["scope"], "ts": r["ts"], "reason": r["reason"]}
                for (a, tr), run in self.env.runs.items():
                    if a == r["agent"]:
                        run["clean"] = False
            elif t == "lift":
                self.active.pop(r["pause_id"], None)
                if r.get("nonce"):
                    self.used_nonces.add(r.get("nonce"))
                for (a, tr), s in self.sensors.items():
                    if a == r["agent"]:
                        s.lift("operator")
            elif t == "lift_rejected" and r.get("nonce"):
                self.used_nonces.add(r["nonce"])
            elif t == "alert_sent":
                self.alerts_sent[r["pause_id"]].add(r["slot"])
            elif t == "ack":
                self.acked.add(r["pause_id"])
            elif t == "forwarded":                    # counted before it was sent; unsettled, it stays counted (D5)
                self._hold(r["agent"], r["fid"], float(r.get("t", r["ts"])), float(r.get("held") or 0))
            elif t == "reply_cut" and r.get("charged_extra"):
                self.env.add_day_cost(r["agent"], float(r.get("t", r["ts"])), float(r["charged_extra"]))
            elif t == "forward_unsent":
                self._release(r["fid"])
            elif t == "forward_unsettled":
                self.__dict__.setdefault("_held", {}).pop(r["fid"], None)
            elif t == "response" and r.get("day"):
                self.env.on_day(r["agent"], float(r.get("t", r["ts"])), float(r.get("cost") or 0))
            elif t == "response" and r.get("tree") is not None and r.get("fed"):
                self.env.on_usage(r["agent"], r["tree"], r.get("job", "default"), float(r.get("t", r["ts"])), float(r.get("cost") or 0))
                if r.get("model"):
                    self.observed[r["agent"]].add(r["model"])
            elif t == "run_closed":
                self.env.runs.pop((r["agent"], r["tree"]), None)
                if r.get("clean"):
                    self.env.add_history(r["agent"], r["job"], {"cost": r["cost"], "decisions": r["decisions"],
                                                                "start": 0.0, "last": r["secs"]})
            elif t in ("seat", "seat_moved", "seat_reset"):
                self.lineage.set_seat(r["agent"], r["seat"], float(r.get("t", r["ts"])))
            elif t == "seat_cleared":
                # a director's seat reset survives a restart (before this, replay brought the old seat back)
                self.lineage.seats.pop(r["agent"], None)
            elif t == "body_seal":
                self.body_seals[r["agent"]] = {"hash": r.get("hash"), "seal": r.get("seal") or {}}
            elif t == "brain_seal":
                self.seals[r["agent"]] = r["brain"]
                if r.get("nonce"):
                    self.used_nonces.add(r["nonce"])
            elif t == "probe_baseline":
                self.probe_base[(r["agent"], r["brain"])] = r["results"]
            elif t == "probe_run" and "exact_unanswered" in r:
                # the unanswered window survives a restart (set point 5 O19)
                self._unverifiable[r["agent"]] = ((self._unverifiable.get(r["agent"]) or []) + [bool(r["exact_unanswered"])])[-4:]

    # ------------------------------------------------------------------ the brain record
    def _check_brains_at_start(self):
        for agent in self.cfg.get("agents", {}):
            b = brainmod.brain_cfg(self.cfg, agent)
            if not b:
                continue
            hsh = brainmod.brain_hash(b)
            sealed = self.seals.get(agent)
            if sealed is None:
                self.log.append(agent, "brain_unsealed", brain=hsh[:16])
            elif sealed != hsh:
                self.log.append(agent, "brain_changed", sealed=sealed[:16], now=hsh[:16])
                self._trip(agent, "brain", "agent", "the brain record changed without a re-seal (sealed "
                           + sealed[:12] + ", now " + hsh[:12] + ")")

    def seal_body(self, agent, seal):
        """The harness side of the record: which body (harness, version, install, config, skills) and which papers
        the agent runs under, as root measured them just before a trip. Logged as body_seal; a difference from the
        last one is also logged as body_changed, naming the fields that moved. It records; it does not pause."""
        if agent not in self.cfg.get("agents", {}):
            return {"error": "unknown agent"}
        if not isinstance(seal, dict) or len(json.dumps(seal)) > 16384:
            return {"error": "bad seal"}
        clean = {str(k)[:64]: v for k, v in seal.items() if isinstance(v, (str, int, float, bool, type(None), dict, list))}
        h = sha256_hex(json.dumps(clean, sort_keys=True, separators=(",", ":")).encode())[:16]
        with self.lock:
            prev = self.body_seals.get(agent)
            self.log.append(agent, "body_seal", hash=h, seal=clean, parent=prev["hash"] if prev else None)
            changed = []
            if prev and prev["hash"] != h:
                old = prev.get("seal") or {}
                changed = sorted(k for k in set(old) | set(clean) if old.get(k) != clean.get(k))
                self.log.append(agent, "body_changed", **{"from": prev["hash"], "to": h, "fields": changed})
            self.body_seals[agent] = {"hash": h, "seal": clean}
        return {"hash": h, "changed": bool(changed), "fields": changed, "first": prev is None}

    def seal_brain(self, token, now=None):
        with self.lock:
            ok, c, why = liftmod.check_claims(self.lift_key, token, "brain_seal", self.used_nonces, now=now)
            nonce = c.get("nonce") if isinstance(c, dict) else None
            if isinstance(nonce, str):
                self.used_nonces.add(nonce)
            if not ok:
                self.log.append(str((c or {}).get("agent", "-"))[:64], "seal_rejected", reason=why)
                return False, why
            agent = c.get("agent")
            b = brainmod.brain_cfg(self.cfg, agent)
            hsh = brainmod.brain_hash(b) if b else None
            if not b or c.get("brain") != hsh:
                self.log.append(str(agent)[:64], "seal_rejected", reason="the token names a different brain record")
                return False, "the token names a different brain record"
            parent = self.seals.get(agent)
            self.log.append(agent, "brain_seal", brain=hsh, parent=parent or "none", nonce=nonce,
                            allow=b.get("allow"), pins=sorted((b.get("pins") or {}).keys()),
                            probe_set=brainmod.sha256_hex(brainmod.canon(brainmod.probe_set(b)))[:16])
            self.seals[agent] = hsh
            for pid, p in list(self.active.items()):
                if p["agent"] == agent and p["reason"].startswith("brain:"):
                    self.active.pop(pid, None)
                    self.log.append(agent, "lift", pause_id=pid, nonce=None, by="operator, signed brain seal")
            return True, "sealed"

    # ------------------------------------------------------------------ the latch
    def inflight_acquire(self, agent):
        with self.lock:
            inf = self.__dict__.setdefault("_inflight", {})
            cap = int(self.agent_cfg(agent).get("max_inflight", 4))
            if inf.get(agent, 0) >= cap:
                return False
            inf[agent] = inf.get(agent, 0) + 1
            return True

    def inflight_release(self, agent):
        with self.lock:
            inf = self.__dict__.setdefault("_inflight", {})
            inf[agent] = max(0, inf.get(agent, 0) - 1)

    def refusal_row(self, agent, kind, **kw):
        """Refusal rows are capped per agent: at most REFUSAL_ROWS in each REFUSAL_WINDOW seconds; the rest are counted
        and written as one refusals_suppressed row when the window turns over (B49). Every refusal is told to the
        daemon too, which keeps it on the record (inside H2)."""
        self.capped_row(agent, kind, bucket="refusal", **kw)
        self.report_refusal(agent, kind, kw)

    def report_refusal(self, agent, kind, kw):
        """Told to the daemon: the kind, the agent (only a name in the config, else "-") and a digest of the details,
        never the details: what the agent sent stays out of the record. A refusal the daemon made itself
        (daemon_limit) is the daemon's own row already."""
        if self.link is None or kind == "daemon_limit":
            return
        import hashlib
        a = agent if agent in (self.cfg.get("agents") or {}) else "-"
        dg = hashlib.sha256(json.dumps([a, kind, kw], sort_keys=True, default=str).encode()).hexdigest()[:32]
        with self._rep_lock:
            k = (a, kind, dg)
            if k in self._rep:
                self._rep[k] += 1
            elif len(self._rep) < REPORT_KEYS:
                self._rep[k] = 1
            else:
                self._rep_lost += 1
            if self._rep_thread is None:
                self._rep_thread = threading.Thread(target=self._report_loop, daemon=True)
                self._rep_thread.start()
        self._rep_event.set()

    def _report_loop(self):
        while True:
            self._rep_event.wait()
            time.sleep(REPORT_EVERY_S)               # a batch a second at most, however fast the refusals come
            with self._rep_lock:
                batch = list(self._rep.items())[:REPORT_BATCH]
                for k, _ in batch:
                    del self._rep[k]
                lost, self._rep_lost = self._rep_lost, 0
                if not self._rep:
                    self._rep_event.clear()
            if not batch and not lost:
                continue
            body = {"refusals": [{"agent": k[0], "kind": k[1], "digest": k[2], "count": n} for k, n in batch],
                    "lost": lost}
            try:
                ok = self.link._post("refused", body) is not None
            except Exception:
                ok = False
            if not ok:
                # not told: kept to tell again where there is room, else counted as lost; then a pause before trying
                with self._rep_lock:
                    for k, n in batch:
                        if k in self._rep or len(self._rep) < REPORT_KEYS:
                            self._rep[k] = self._rep.get(k, 0) + n
                        else:
                            self._rep_lost += n
                    self._rep_lost += lost
                    self._rep_event.set()
                time.sleep(5)

    def capped_row(self, agent, kind, bucket="refusal", **kw):
        """A row under the per-agent cap. Refusals and lineage rows (branch, rewrite, link) have a bucket each, so a
        flood of one can't hide the other (SP9 D5)."""
        now = time.time()
        if agent not in (self.cfg.get("agents") or {}):
            agent = "-"                               # a name from the URL that isn't an agent shares one bucket
        with self.lock:
            st = self.__dict__.setdefault("_refusals", {})
            w = st.get((agent, bucket))
            if w is None or now - w["start"] >= REFUSAL_WINDOW:
                if w and w["suppressed"]:
                    self.log.append(agent, "refusals_suppressed" if bucket == "refusal" else "rows_suppressed",
                                    count=w["suppressed"], kinds=w["kinds"], window_start=round(w["start"], 3))
                w = st[(agent, bucket)] = {"start": now, "n": 0, "suppressed": 0, "kinds": {}}
            w["n"] += 1
            if w["n"] <= REFUSAL_ROWS:
                self.log.append(agent, kind, **kw)
            else:
                w["suppressed"] += 1
                w["kinds"][kind] = w["kinds"].get(kind, 0) + 1

    def paused_for(self, agent, lane):
        with self.lock:
            for pid, p in self.active.items():
                if p["agent"] != agent:
                    continue
                if p["scope"] == "agent":
                    return pid, p
                if p["scope"].startswith("job:") and lane == "cron_" + p["scope"][4:]:
                    return pid, p
            return None, None

    def pause(self, agent, scope, reason, signals=None):
        with self.lock:
            for pid, p in self.active.items():
                if p["agent"] == agent and p["scope"] in (scope, "agent"):
                    return pid
            pid = "p" + os.urandom(6).hex()
            row = self.log.append(agent, "pause", pause_id=pid, scope=scope, reason=reason[:300], signals=signals or {})
            self.active[pid] = {"agent": agent, "scope": scope, "ts": row["ts"], "reason": reason[:300]}
            self.log.append(agent, "alert_queued", pause_id=pid)
            for (a, tr), run in self.env.runs.items():
                if a == agent:
                    run["clean"] = False
        self.send_due_alerts()
        return pid

    def _trip(self, agent, kind, scope, reason, key=None, signals=None):
        """A non-sensor trip: pause in pause mode, would_pause once in watch mode."""
        if self.mode == "pause":
            return self.pause(agent, scope, kind + ": " + reason, signals=signals)
        k = (agent, key or kind)
        if k not in self.would:
            self.would.add(k)
            self.log.append(agent, "would_pause", tree=key or "-", reason=(kind + ": " + reason)[:240], signals=signals or {})
        return None

    def try_lift(self, token, now=None):
        with self.lock:
            ok, claims, why = liftmod.check(self.lift_key, token, {k: v["agent"] for k, v in self.active.items()},
                                            self.used_nonces, now=now)
            nonce = claims.get("nonce") if isinstance(claims, dict) else None
            if not ok:
                self.log.append(str((claims or {}).get("agent", "-"))[:64], "lift_rejected", reason=why,
                                nonce=nonce if isinstance(nonce, str) else None)
                if isinstance(nonce, str):
                    self.used_nonces.add(nonce)       # a signed token is good once, even when refused
                return False, why
            self.used_nonces.add(nonce)
            pid, agent = claims["pause_id"], claims["agent"]
            self.active.pop(pid, None)
            self.log.append(agent, "lift", pause_id=pid, nonce=nonce, by="operator, signed lift")
            for (a, tr), s in self.sensors.items():
                if a == agent:
                    s.lift("operator")
            self.would = {k for k in self.would if k[0] != agent}
            return True, "lifted"

    def reset_seat(self, token, now=None):
        with self.lock:
            ok, c, why = liftmod.check_claims(self.lift_key, token, "seat_reset", self.used_nonces, now=now)
            if isinstance(c, dict) and isinstance(c.get("nonce"), str):
                self.used_nonces.add(c["nonce"])
            if not ok:
                self.log.append("-", "seat_reset_rejected", reason=why)
                return False, why
            self.lineage.seats.pop(c["agent"], None)
            self.log.append(c["agent"], "seat_cleared", nonce=c["nonce"])
            return True, "the next caller becomes the seat"

    def ack(self, pause_id):
        with self.lock:
            if pause_id in self.acked:
                return False
            self.acked.add(pause_id)
            self.log.append("-", "ack", pause_id=pause_id)
            return True

    # ------------------------------------------------------------------ alerts (outbox first, then send)
    def send_due_alerts(self, now=None):
        now = now or time.time()
        sent = 0
        with self.lock:
            for pid, p in list(self.active.items()):
                if pid in self.acked:
                    continue
                due = [i for i, d in enumerate(ALERT_SLOTS) if now + TS_ROUNDING_S >= p["ts"] + d]
                if not due:
                    continue
                slot = due[-1]
                if slot in self.alerts_sent[pid]:
                    continue
                msg = {"pause_id": pid, "agent": p["agent"], "scope": p["scope"], "reason": p["reason"],
                       "since": p["ts"], "attempt": slot, "lift": f"trigpoint-door lift {pid} --agent {p['agent']}"}
                try:
                    with open(self.alert_sink, "a") as f:
                        f.write(json.dumps(msg) + "\n")
                    self.log.append(p["agent"], "alert_sent", pause_id=pid, slot=slot)
                    self.alerts_sent[pid].add(slot)
                    sent += 1
                except Exception as e:
                    self.log.append(p["agent"], "alert_failed", pause_id=pid, slot=slot, err=type(e).__name__)
        return sent

    # ------------------------------------------------------------------ identity of a call
    def peer_info(self, lport):
        """Ask the peer helper which process owns the caller's end of this connection. None if not in use or down."""
        if self.seat_by != "pid" or not lport:
            return None
        if self.cfg.get("host", "127.0.0.1") != "127.0.0.1":
            # the helper reads IPv4 loopback connections only; any other bind would get "none" for every caller
            now = time.time()
            if now - self._peer_warned >= 60:
                self._peer_warned = now
                self.log.append("-", "peer_unavailable", why="door host is not 127.0.0.1")
            return None
        ans = peermod.ask(lport, self.peer_sock, self.peer_timeout)
        if ans is None or not peermod.seat_from(ans):
            now = time.time()
            if now - self._peer_warned >= 60:
                self._peer_warned = now
                self.log.append("-", "peer_unavailable", why="no answer" if ans is None else
                                ("not found" if ans.get("none") else str(ans.get("error", "?"))[:40]))
            return None
        return ans

    def note_peer_refusal(self, agent, lane, why):
        """Refusals for "no helper answer" are logged at most once per 10 s per agent, with the count since the last
        row, so a flood of them can't bloat the record; status shows the running total."""
        # told to the daemon each time, as every refusal is (counted there, D5; outside review M2); the door's own
        # log keeps its one row per 10 s
        self.report_refusal(agent, "call_refused", {"lane": lane, "why": why})
        with self.lock:
            st = self._peer_refusals.setdefault(agent, {"n": 0, "pending": 0, "last": 0.0})
            st["n"] += 1; st["pending"] += 1
            now = time.time()
            if now - st["last"] >= 10:
                self.log.append(agent, "call_refused", lane=lane, why=why, count=st["pending"])
                st["pending"] = 0; st["last"] = now

    def identify(self, agent, lane, headers, facts, peer, t, pinfo=None, seat_only=False):
        """(conv, tree, who). Logs lineage events and seat changes; a second seat trips the latch. seat_only: the seat
        is checked and nothing else (a refused request makes no conversation; SP11 F1)."""
        with self.lock:
            if t - self.__dict__.get("_last_prune", 0.0) > 60:        # everyone, once a minute (SP9 D5)
                self._prune_tables(t)
                for a in list(self.lineage.count):
                    self.lineage.recount(a)
                self._last_prune = t
            seat = peermod.seat_from(pinfo) or self.lineage.seat_of(peer, headers)
            sc = self.lineage.check_seat(agent, seat, t, alive=peermod.alive)
            extra = {"uid": pinfo.get("uid"), "comm": pinfo.get("comm")} if pinfo else {}
            if pinfo and pinfo.get("shared"):
                extra["shared"] = pinfo["shared"]
            if pinfo and int(pinfo.get("shared") or 1) > 1:
                # One door connection held by more than one process (fork after connect, a passed descriptor). An
                # honest harness never shares its door socket across processes: treat it as a second seat.
                self.capped_row(agent, "second_seat", bucket="seat", seat=seat, live=seat, t=t, why="socket shared by processes", **extra)
                self._trip(agent, "second seat", "agent",
                           "a door connection is held by %d processes at once" % int(pinfo["shared"]), key="shared:" + seat)
            if sc == "first":
                self.log.append(agent, "seat", seat=seat, t=t, **extra)
            elif sc == "moved":
                self.capped_row(agent, "seat_moved", bucket="seat", seat=seat, t=t, **extra)
            elif sc == "second":
                self.capped_row(agent, "second_seat", bucket="seat", seat=seat, live=self.lineage.seats[agent]["seat"], t=t, **extra)
                self._trip(agent, "second seat", "agent", "a second caller is using this agent's pass while the first is live",
                           key="seat:" + seat)
            if seat_only:
                return None, None, ("root" if lane == "main" or lane.startswith("cron_") else None)
            conv, evs = self.lineage.conversation(agent, lane, headers, facts, t)
            for typ, f in evs:
                self.capped_row(agent, typ, bucket="lineage", lane=lane, **f)
            tree, link = self.lineage.tree_for(agent, lane, conv, headers, t)
            if link:
                self.capped_row(agent, "link", bucket="lineage", lane=lane, conv=conv, parent=link[1], how=link[0])
            if self.lineage.over(agent, CONV_MAX):            # this agent only, and only when over its bound (SP9 D5)
                self._prune_tables(t, only=agent)
                self.lineage.recount(agent)
            who = "root" if lane == "main" or lane.startswith("cron_") else conv
            return conv, tree, who

    # ------------------------------------------------------------------ before forwarding: call-level checks
    def gate_cheap(self, agent, lane, facts, t):
        """Before identify (SP9 D5): the model list, pins, the max-output setting, the per-call cap and the day cap,
        then the daemon's limits, if the door has a daemon (asked outside the door's lock). None, or the reason this
        one call is refused. May trip the latch itself; the daemon pauses on its own side."""
        why = self._gate_cheap_door(agent, lane, facts, t)
        if why or self.link is None:
            return why
        old = getattr(self._tl, "hold", None)
        if old:                                          # a call checked here earlier and refused before it was sent
            self._tl.hold = None
            self.link.release(old)
        hold, line = self.link.check(str(facts.get("model") or "")[:200], facts.get("max_out"))
        if line:
            with self.lock:
                self.refusal_row(agent, "daemon_limit", lane=lane, line=line[:200])
            return line
        self._tl.hold = hold
        return None

    def release_pending_hold(self):
        """The daemon's hold for a call this thread checked and never sent (refused after the check: no upstream, too
        many in flight, a pause, the upstream unreachable, the client gone): released, so it counts nothing (D11,
        round 2 RT-M1). reserve() takes the hold off the thread when the call is sent, so this finds none then."""
        hold = getattr(self._tl, "hold", None)
        if hold:
            self._tl.hold = None
            if self.link is not None:
                self.link.release(hold)

    def _gate_cheap_door(self, agent, lane, facts, t):
        with self.lock:
            b = brainmod.brain_cfg(self.cfg, agent)
            if b:
                if not brainmod.model_allowed(b, facts["model"]):
                    self.refusal_row(agent, "model_refused", lane=lane, asked=facts["model"][:80])
                    return "the model asked for is not on this agent's list"
                pin = brainmod.check_pins(b, facts)
                if pin:
                    self.refusal_row(agent, "pin_refused", lane=lane, setting=pin[0], why=pin[1])
                    return f"the request's {pin[0]} setting {pin[1]}"
            envc = self.agent_cfg(agent).get("envelope") or {}
            cap = envc.get("per_call_out")
            mo = facts.get("max_out")
            if isinstance(mo, bool) or (mo is not None and not isinstance(mo, (int, float))):
                return "the request's max output setting must be a number"          # SP9 round 1 L4
            if cap is not None:
                # Some harnesses (Hermes since mid-2026) never send an output cap. With uncapped_ok the door lets
                # those through and holds the cap on the reply instead: a reply that used more trips the latch.
                if (mo is None and not envc.get("uncapped_ok")) or (isinstance(mo, (int, float)) and mo > cap):
                    self.refusal_row(agent, "envelope", level="call", used=mo, limit=cap, what="max output asked")
                    return f"the request asks for more output than this agent's per-call cap ({cap})"
            e = self.env.check_day(agent, t)              # every lane answers to the day cap (B49)
            if e:
                self._envelope_spent(agent, None, e)
                return f"the day envelope is spent ({e[3]} {e[1]} of {e[2]})"
            return None

    def gate_run(self, agent, lane, conv, tree, t):
        """After identify: the run envelope, for fed lanes. Trips the latch; returns nothing."""
        with self.lock:
            if lane in FED_LANES or lane.startswith("cron_"):
                self._close_runs(t)
                e = self.env.check(agent, tree, self.job_of(tree), t, ahead=True)
                if e:
                    self._envelope_spent(agent, tree, e)
            return None

    def gate_request(self, agent, lane, conv, tree, facts, t):
        """Both gates, in order (kept for callers that have a conversation already)."""
        return self.gate_cheap(agent, lane, facts, t) or self.gate_run(agent, lane, conv, tree, t)

    # ------------------------------------------------------------------ counting a call before it is sent (SP9 D5)
    def reserve(self, agent, lane, conv, tree, t):
        """Every forwarded call is counted on the day before it is sent: one call and missing_usage_usd. The reply
        settles it. A door that dies with calls in flight restarts with each of them still counted."""
        amt = float((self.agent_cfg(agent).get("envelope") or {}).get("missing_usage_usd", 0.05))
        fid = os.urandom(8).hex()
        with self.lock:
            self.log.append(agent, "forwarded", fid=fid, lane=lane, conv=conv, tree=tree, t=t, held=round(amt, 6))
            self._hold(agent, fid, t, amt)
            hold = getattr(self._tl, "hold", None)
            if hold:
                self._tl.hold = None
                self._daemon_holds[fid] = hold
        return fid

    def _hold(self, agent, fid, t, amt):
        self.__dict__.setdefault("_held", {})[fid] = (agent, t, amt)
        self.env.on_day(agent, t, amt)

    def _release(self, fid, keep_call=False):
        """keep_call: the upstream answered with an error. The held dollars go, the call stays counted, so
        per_day_calls bounds requests the upstream refuses (SP9 D6)."""
        h = self.__dict__.setdefault("_held", {}).pop(fid, None)
        if h:
            self.env.release_day(h[0], h[1], h[2], keep_call=keep_call)
        return h is not None

    def keep_held(self, agent, fid, why, cut_usd=None):
        """The call may have reached the upstream but no reply was read: it stays counted. The daemon is told too:
        at its hold, or, for a reply the door cut, at what the cut charges, and that it was cut (round 3 H1)."""
        with self.lock:
            if self.__dict__.setdefault("_held", {}).pop(fid, None) is not None:
                self.log.append(agent, "forward_unsettled", fid=fid, why=why[:80])
            hold = self._daemon_holds.pop(fid, None)
        if hold and self.link is not None:
            self.link.settle(hold, cut_usd, None, cut=why if cut_usd is not None else None)

    def cut_usd(self, agent):
        return float((self.agent_cfg(agent).get("envelope") or {}).get("cut_usd", 0.50))

    def brain_checks(self, agent):
        """Is there a brain gate for this agent (so a stream's model is worth checking early)?"""
        return bool(brainmod.brain_cfg(self.cfg, agent))

    def brain_refused(self, agent, asked, model):
        """The early check caught a model that isn't the sealed brain: recorded and tripped now (SP12 note 5)."""
        model = str(model)[:80]
        with self.lock:
            self.log.append(agent, "brain_mismatch", asked=asked[:80], observed=model, stage="early")
            self._trip(agent, "brain", "agent", f"the model that answered ({model}) is not the sealed brain for {asked}",
                       key="brain:" + model)

    def brain_answer_ok(self, agent, asked, model):
        b = brainmod.brain_cfg(self.cfg, agent)
        return not b or brainmod.observed_ok(b, asked, model)

    def reply_cut(self, agent, lane, conv, tree, why, t):
        """A reply too big or too slow was cut at the door. The call stays counted; the agent's call envelope trips:
        no honest reply comes near the cap (SP9 D8)."""
        envc = self.agent_cfg(agent).get("envelope") or {}
        extra = max(0.0, float(envc.get("cut_usd", 0.50)) - float(envc.get("missing_usage_usd", 0.05)))
        with self.lock:
            # charged cut_usd in all: the held flat amount plus this (SP11 F4)
            self.log.append(agent, "reply_cut", lane=lane, conv=conv, tree=tree, why=why[:80], t=t, charged_extra=round(extra, 6))
            self.env.add_day_cost(agent, t, extra)
            self._trip(agent, "envelope", "agent", "the call envelope is spent (%s)" % why[:80], key="cut:" + str(tree))

    def release_unsent(self, agent, fid, why):
        """The call never left the door (the upstream could not be connected to): it is not counted."""
        with self.lock:
            if self._release(fid):
                self.log.append(agent, "forward_unsent", fid=fid, why=why[:80])
            hold = self._daemon_holds.pop(fid, None)
        if hold and self.link is not None:
            self.link.release(hold)

    def _envelope_spent(self, agent, tree, e):
        level, used, limit, what = e
        self.capped_row(agent, "envelope", bucket="envelope", level=level, used=used, limit=limit, what=what, tree=tree)
        tree = tree or "-"
        scope = "job:" + tree[5:] if (tree.startswith("cron_") and level.startswith("job")) else "agent"
        self._trip(agent, "envelope", scope, f"the {level} envelope is spent ({what} {used} of {limit})",
                   key="env:" + (tree if not level.startswith("day") else "-") + level)

    def _close_runs(self, now):
        for (agent, tree), run in self.env.close_stale(now, self.run_gap_s):
            secs = max(0.0, run["last"] - run["start"])
            self.log.append(agent, "run_closed", tree=tree, job=run["job"], cost=round(run["cost"], 6),
                            decisions=run["decisions"], secs=round(secs, 2), clean=run["clean"])
            if run["clean"]:
                self.env.add_history(agent, run["job"], run)
            self.seen_progress.pop((agent, tree), None)

    # ------------------------------------------------------------------ feeding the sensor
    def _feed(self, agent, tree, ev, pk=None):
        ev = {k: v for k, v in ev.items() if v is not None}
        self.log.append(agent, "sev", tree=tree, ev=ev, **({"pk": pk} if pk else {}))
        s = self.sensor(agent, tree)
        if pk:
            s.progress_kind = pk
        s.observe(dict(ev))
        g = s.gate()
        if g and g["action"] == "pause":
            sig = s.vector() if s.reading else {}
            if self.sensor_mode == "pause":
                scope = "job:" + tree[5:] if tree.startswith("cron_") else "agent"
                return self.pause(agent, scope, "sensor: " + str(g.get("reason", ""))[:240], signals=sig)
            if (agent, tree) not in self.would:
                self.would.add((agent, tree))
                self.log.append(agent, "would_pause", tree=tree, reason=str(g.get("reason", ""))[:240], signals=sig)
        return None

    def _progress(self, agent, tree, kind, key, t, content=None):
        rules = self.rules(agent, tree)
        seen = self.seen_progress[(agent, tree)]
        pk = rules.classify(kind, key, seen, content)
        if kind == "test_passed":
            seen.add("test:" + str(key))
        if kind == "file_changed" and content:
            seen.add("file:" + str(key) + "|" + str(content))
        self.log.append(agent, "progress", tree=tree, kind=kind, credit=pk, key=sha256_hex(str(key))[:12])
        self._feed(agent, tree, {"type": "progress", "t": t, "kind": kind, "key": sha256_hex(str(key))[:12]}, pk=pk)

    def post_outcome(self, agent, tree, key, t=None):
        """An outcome receipt from the operator's own checker: named progress for that job."""
        with self.lock:
            self._progress(agent, tree, "outcome", key, t or time.time())
            return True

    def on_request(self, agent, lane, conv, tree, facts, t, who, test_events=None):
        """Called before forwarding. Feeds tool results, derived progress and lineage events."""
        with self.lock:
            self.log.append(agent, "request", lane=lane, conv=conv, tree=tree, n_msgs=facts["n_msgs"],
                            sys=facts["sys_hashes"], tools=facts["tools_hash"], n_tools=facts["n_tools"],
                            model=facts["model"][:80], body=facts.get("body_hash"), wire=facts.get("wire", "openai"))
            self.lineage.note_results(agent, facts["results"])
            if lane not in FED_LANES and not lane.startswith("cron_"):
                return
            pend = self.calls[(agent, conv)]
            res_events, derived = [], []
            budget = NORM_REQUEST_BUDGET
            # A harness may resend results it already sent (Claude Code -p merges its whole run into one turn): a result
            # whose id this agent's door has counted, and that no reply has issued again since, is history, not a new
            # result (PL2). An id a model hands out again (some reuse "call_1" every turn) is pending again and counts.
            seen = self.answered[agent]
            fresh = []
            for r in facts["results"]:
                rid = r.get("id")
                if rid and rid in seen and (agent, rid) not in self.call_ids:
                    continue
                fresh.append(r)
                if rid:
                    seen[rid] = None
                    while len(seen) > ANSWERED_MAX:
                        seen.pop(next(iter(seen)))
            for r in fresh:
                tool, sig, args = self._take_call(agent, conv, pend, r["id"])
                try:
                    a = json.loads(args) if isinstance(args, str) and args.strip().startswith(("{", "[")) else args
                except Exception:
                    a = args
                if budget > 0:
                    out = result_hash(strip_harness_note(r["text"]), a)
                    budget -= min(len(r["text"] or ""), NORM_TEXT_MAX)
                else:
                    out = ks_h("raw", sha256_hex((r["text"] or "").encode("utf-8", "replace")))
                ok = result_ok(r["text"])
                res_events.append({"type": "result", "t": t, "tool": tool or "unknown", "sig": sig,
                                   "ok": ok, "out_hash": out, "agent": who})
                p = path_of(a) if (tool in WRITE_TOOLS and ok) else None
                derived.append(("file_changed", p, sha256_hex(str(args))[:16]) if p else None)
            if test_events is not None:
                order = test_events
            else:
                order = []
                for i in range(len(res_events)):
                    order.append({"r": i})
                    if derived[i]:
                        order.append({"type": "progress", "kind": derived[i][0], "key": derived[i][1], "_content": derived[i][2]})
                if facts.get("new_human") and lane == "main" and facts["n_msgs"] > 2:
                    order.append({"type": "human", "t": t})
            for item in order:
                if "r" in item:
                    if isinstance(item["r"], int) and 0 <= item["r"] < len(res_events):
                        ev = dict(res_events[item["r"]])
                        if isinstance(item.get("t"), (int, float)):
                            ev["t"] = float(item["t"])
                        if isinstance(item.get("agent"), str):
                            ev["agent"] = item["agent"][:64]
                        self._feed(agent, tree, ev)
                elif isinstance(item, dict) and item.get("type") == "progress":
                    tt = float(item["t"]) if isinstance(item.get("t"), (int, float)) else t
                    self._progress(agent, tree, str(item.get("kind", "")), item.get("key"), tt, item.get("_content"))
                elif isinstance(item, dict) and item.get("type") in ("spawn", "child_done", "wake", "human"):
                    ev = {k: item[k] for k in ("type", "t", "kind", "key", "child", "depth", "parent", "changed") if k in item}
                    ev.setdefault("t", t)
                    self._feed(agent, tree, ev)

    def on_reply(self, agent, lane, conv, tree, payload, is_stream, t, who, status, wire="openai", asked=None, flags=None,
                 fid=None):
        """Accounts a reply. flags["seen"] (the door's own reading) is set only when every step finished: a reply whose
        accounting raised has none, and a translated reply without it ends failed (SP12 note 4)."""
        f = {} if flags is None else flags
        try:
            self._on_reply(agent, lane, conv, tree, payload, is_stream, t, who, status, wire=wire, asked=asked, flags=f,
                           fid=fid)
        finally:
            if "_seen" in f:
                f["seen"] = f.pop("_seen")
            cost, out = f.pop("_cost", None), f.pop("_out", None)
            hold = self._daemon_holds.pop(fid, None) if fid else None
            if self.link is not None and hold:               # told after the door's lock is let go
                if cost is not None:
                    self.link.settle(hold, cost, out)
                elif not (200 <= int(status or 0) < 300):
                    # an error reply: the call went out, so it is a call, at no cost (round 2 RT-M3)
                    self.link.settle(hold, 0.0, None)
                else:
                    # a paid reply the door couldn't account: told at once as "no reply read", so the daemon counts it
                    # at its hold now, a model row with it, never half an hour later (outside review M1)
                    self.link.settle(hold, None, None)

    def _on_reply(self, agent, lane, conv, tree, payload, is_stream, t, who, status, wire="openai", asked=None, flags=None,
                  fid=None):
        W = WIRES.get(wire, wire_openai)
        ok = 200 <= int(status or 0) < 300               # any 2xx is a paid reply, accounted like a 200 (SP11 F9)
        # read before the lock: a slow reply to read holds up only its own call (SP12 note 5)
        rep = W.read_reply(payload, is_stream) if ok else {"usage": None, "calls": [], "finish": None,
                                                            "model": None, "text": "", "parse_ok": False}
        with self.lock:
            if flags is not None:                        # what the door read, for a translated reply (SP12 note 3); handed
                # (read, calls): read is whether the reader itself could read it (an upstream error event is read)
                flags["_seen"] = (not rep.get("read_failed", not rep["parse_ok"]),
                                  [(c["id"], c["name"], c["args"]) for c in rep["calls"]])   # handed over at the end
            tokens, cost = W.usage_cost(rep["usage"])
            fed = ok and (lane in FED_LANES or lane.startswith("cron_"))
            # A 200 reply with no usage block is still a paid call: it counts as a call and is charged a fixed amount,
            # so the day cap holds whatever the caller asked the upstream to report (SP9 D4).
            # "No usage" is any 200 whose usage has no real output count; it is charged at least the flat amount and
            # its output is estimated from everything the reply carries, so per_call_out still holds (SP10 E2).
            real_out = W.output_count(rep["usage"], is_stream, rep.get("usage_final", True)) if ok else None
            missing = ok and real_out is None
            est_out = None
            priced = None
            envc = self.agent_cfg(agent).get("envelope") or {}
            if ok and not missing and not W.has_cost(rep["usage"]):
                # a count but no cost: priced from the agent's configured rates, or at least the flat amount (SP11 F3)
                pin, pout = envc.get("price_in_per_mtok"), envc.get("price_out_per_mtok")
                if isinstance(pin, (int, float)) and isinstance(pout, (int, float)):
                    cost = (W.in_tokens(rep["usage"]) * pin + float(real_out) * pout) / 1e6
                    priced = "configured"
                else:
                    cost = max(cost, float(envc.get("missing_usage_usd", 0.05)))
                    priced = "flat"
            if not math.isfinite(cost) or cost < 0:     # a NaN or negative cost would blind the day cap (SP11 L4)
                cost = float(envc.get("missing_usage_usd", 0.05))
            if missing:
                cost = max(cost, float((self.agent_cfg(agent).get("envelope") or {}).get("missing_usage_usd", 0.05)))
                a, o = W.output_chars(payload, is_stream)
                est_out = a // 4 + o
                self.log.append(agent, "usage_missing", lane=lane, conv=conv, tree=tree, charged=cost, t=t,
                                est_out=est_out)
            day_only = ok and not fed                            # counted to the day, not a run (B49, SP9 D4)
            model = str(rep["model"] or "")[:80]
            self.log.append(agent, "response", lane=lane, conv=conv, status=status, finish=rep["finish"],
                            model=model, tokens=tokens, cost=round(cost, 6), tree=tree, job=self.job_of(tree),
                            t=t, fed=fed, day=day_only, charged=missing,
                            n_calls=len(rep["calls"]), parse_ok=rep["parse_ok"], reply=sha256_hex(payload)[:16], wire=wire,
                            **({"settles": fid} if fid else {}), **({"priced": priced} if priced else {}))
            if fid:
                self._release(fid, keep_call=not ok)   # the reservation goes; the reply's own cost follows
            if ok and flags is not None:
                flags["_cost"] = cost                    # the daemon's count, told by on_reply
                flags["_out"] = int(real_out) if isinstance(real_out, (int, float)) else est_out
            if ok and model:
                self.observed[agent].add(model)
            # the brain gate, on the way back
            b = brainmod.brain_cfg(self.cfg, agent)
            if b and ok and asked is not None and not brainmod.observed_ok(b, asked, model):
                self.log.append(agent, "brain_mismatch", asked=asked[:80], observed=model)
                if flags is not None:
                    flags["brain_mismatch"] = True
                self._trip(agent, "brain", "agent", f"the model that answered ({model}) is not the sealed brain for {asked}",
                           key="brain:" + model)
            if self.test_mode and self.cfg.get("test_pause_after_replies") and ok and lane == "main":
                self._test_replies = getattr(self, "_test_replies", 0) + 1
                if self._test_replies == int(self.cfg["test_pause_after_replies"]):
                    self.pause(agent, "agent", "operator: test pause mid-task")
            if not ok:
                return
            self.lineage.note_calls(agent, conv, tree, rep["calls"], t)
            # per-call output cap, measured
            cap = (self.agent_cfg(agent).get("envelope") or {}).get("per_call_out")
            out_tok = real_out
            if cap is not None and isinstance(out_tok, (int, float)) and out_tok > cap:
                self._envelope_spent(agent, tree, ("call", out_tok, cap, "output tokens"))
            elif cap is not None and est_out is not None and est_out > cap:
                self._envelope_spent(agent, tree, ("call", est_out, cap, "output tokens (estimated, no usage)"))
            if lane not in FED_LANES and not lane.startswith("cron_"):
                if day_only:
                    self.env.on_day(agent, t, cost)
                    e = self.env.check_day(agent, t)
                    if e:
                        self._envelope_spent(agent, tree, e)
                return
            self._close_runs(t)
            self.env.on_usage(agent, tree, self.job_of(tree), t, cost)      # charged if the reply had no usage (D4)
            if rep["usage"] is not None:          # the sensor is fed only what the upstream reported
                self._feed(agent, tree, {"type": "usage", "t": t, "tokens": tokens, "cost_usd": cost, "agent": who})
            e = self.env.check(agent, tree, self.job_of(tree), t)
            if e:
                self._envelope_spent(agent, tree, e)
            pend = self.calls[(agent, conv)]
            for c in rep["calls"]:
                sig = ks_h(c["name"], c["args"])
                args = c["args"] if not isinstance(c["args"], str) or len(c["args"]) <= PEND_ARGS_MAX else c["args"][:PEND_ARGS_MAX]
                pend[c["id"]] = (c["name"], sig, args)
                self.call_ids[(agent, c["id"])] = conv
                self.answered[agent].pop(c["id"], None)      # issued again: its next result is new (PL2)
                while len(pend) > PEND_MAX:              # oldest first: dicts keep insertion order (SP11 F11)
                    old = next(iter(pend))
                    pend.pop(old)
                    self.call_ids.pop((agent, old), None)
                self._feed(agent, tree, {"type": "call", "t": t, "tool": c["name"], "sig": sig, "agent": who})

    def _take_call(self, agent, conv, pend, cid):
        """The pending call a result answers: in its own conversation, or, when a harness doesn't resend its history
        and so shows up in a new conversation each turn (Claude Code -p), wherever this agent's index says it is (PL2).
        An id the door never issued, or another agent's, matches nothing."""
        got = pend.pop(cid, None)
        if got is None:
            other = self.call_ids.get((agent, cid))
            if other is not None and other != conv:
                got = self.calls.get((agent, other), {}).pop(cid, None)
        self.call_ids.pop((agent, cid), None)
        return got if got is not None else (None, None, None)

    # ------------------------------------------------------------------ probes
    def probe_results(self, agent, send):
        """send(body) -> (status, payload bytes, is_stream=False). Returns {probe id: {...}}."""
        b = brainmod.brain_cfg(self.cfg, agent)
        p = b.get("probes") or {}
        wire = p.get("wire", "openai")
        W = WIRES[wire]
        model = p.get("model") or (b.get("allow") or [""])[0]
        out = {}
        # One exact probe made up for this run: recorded answers can't be replayed for it (set point 5 O19). It
        # only shows a working model is answering live; it says nothing about which model.
        import secrets as _s
        x, y = 10 + _s.randbelow(90), 10 + _s.randbelow(90)
        fresh = {"id": "fresh-sum", "messages": [{"role": "user", "content": f"What is {x} + {y}? Reply with only the number."}],
                 "expect": str(x + y)}
        for item in brainmod.probe_set(b) + [fresh]:
            body = brainmod.probe_body(wire, model, item, p.get("params") or {"temperature": 0})
            status, payload, err = None, b"", None
            for attempt in (1, 2):                       # one retry: an upstream hiccup is not a brain change
                try:
                    status, payload = send(wire, body)
                    err = None
                except Exception as e:
                    status, err = None, type(e).__name__
                if status == 200:
                    break
            if status != 200:
                # no answer is its own result: it is neither a failed exact probe nor a different model
                out[item["id"]] = {"exact": None, "ans": None, "model": None, "unanswered": True, "status": status, "err": err}
                continue
            rep = W.read_reply(payload, False)
            text = (rep.get("text") or "").strip()
            exp = item.get("expect")
            if item["id"] == "fresh-sum":
                text = re.sub(r"[^0-9]", "", text)   # "107." or "107\n" is still 107: a format slip isn't a brain change
            out[item["id"]] = {"exact": (text == exp) if exp is not None else None, "ans": sha256_hex(text)[:16],
                               "model": rep.get("model"), "status": status}
        return out

    def run_probes(self, agent, send, baseline=False):
        with self.lock:
            b = brainmod.brain_cfg(self.cfg, agent)
            if not b or not brainmod.probe_set(b):
                return {"error": "no probe set for this agent"}
            hsh = brainmod.brain_hash(b)
        res = self.probe_results(agent, send)
        with self.lock:
            if baseline:
                if self.seals.get(agent) != hsh:
                    return {"error": "seal the brain record before taking its probe baseline"}
                if any(r.get("unanswered") for r in res.values()):
                    self.log.append(agent, "probe_baseline_refused", why="a probe got no answer")
                    return {"error": "a probe got no answer: no baseline taken (try again when the upstream answers)"}
                self.probe_base[(agent, hsh)] = res
                self.log.append(agent, "probe_baseline", brain=hsh, results=res)
                return {"baseline": True, "n": len(res)}
            base = self.probe_base.get((agent, hsh), {})
            v = brainmod.compare(base, res, float((b.get("probes") or {}).get("drift_pause", 0.5)))
            exact_ids = {i["id"] for i in brainmod.probe_set(b) if "expect" in i} | {"fresh-sum"}
            self.log.append(agent, "probe_run", brain=hsh[:16], results=res, verdict=v,
                            exact_unanswered=any(res.get(p, {}).get("unanswered") for p in exact_ids))
            exact_un = [p for p, r in res.items() if r.get("unanswered") and p in exact_ids]
            # A window, not a streak: an upstream that answers every other run would never make two in a row.
            win = (self._unverifiable.get(agent) or [])[-3:] + [bool(exact_un)]
            self._unverifiable[agent] = win
            if exact_un and v.get("changed"):
                # the check that would catch a swap got no answer on the very run the free answers moved: hard
                self._trip(agent, "brain", "agent", "the brain can't be checked: exact probes " + ",".join(exact_un[:5])
                           + " got no answer while the free answers moved", key="unverifiable-moved:" + hsh)
            elif sum(win) >= 2:
                self._trip(agent, "brain", "agent", f"the brain can't be checked: the exact probes got no answer on {sum(win)} "
                           f"of the last {len(win)} runs", key="unverifiable:" + hsh)
            if v["trip"]:
                self._trip(agent, "brain", "agent", "the sealed probes changed: failed " + ",".join(v["failed"][:5])
                           + f"; models {v['models']}", key="probe:" + hsh)
            elif v.get("drift"):
                # a reading: follows the sensor's mode (watch during the canary weeks, pause when the sensor pauses)
                self.log.append(agent, "probe_drift", brain=hsh[:16], changed=v["changed"], share=v["changed_share"])
                if self.sensor_mode == "pause":
                    self.pause(agent, "agent", "brain: the free-text probe answers moved (changed share %s)" % v["changed_share"])
            return v

    def refusal_for(self, facts, pid, p):
        W = WIRES.get(facts.get("wire", "openai"), wire_openai)
        return W.refusal(facts, PAUSE_TEXT.format(pid=pid, reason=p["reason"][:160]))

    def call_refusal(self, facts, why):
        W = WIRES.get(facts.get("wire", "openai"), wire_openai)
        if why.startswith(("paused:", "paused by hand:", "refused:")):
            # the daemon's own line, whole: it says what is paused, the number and the limit (DAEMON_SPEC D12), ended
            # with a full stop where it has none, so the next sentence reads apart
            line = why if why.rstrip().endswith((".", "!", "?")) else why.rstrip() + "."
            return W.refusal(facts, DAEMON_REFUSED_TEXT.format(line=line))
        return W.refusal(facts, CALL_REFUSED_TEXT.format(why=why))

    def flush_peer_refusals(self):
        with self.lock:
            for agent, st in self._peer_refusals.items():
                if st["pending"]:
                    self.log.append(agent, "call_refused", why="the door could not tell which process is calling (peer helper gave no answer)",
                                    count=st["pending"], flushed=True)
                    st["pending"] = 0; st["last"] = time.time()

    def status(self):
        self.flush_peer_refusals()
        with self.lock:
            return {"mode": self.mode, "active_pauses": self.active, "unacked": [p for p in self.active if p not in self.acked],
                    "log_seq": self.log.seq, "sensors": len(self.sensors), "seals": {a: h[:16] for a, h in self.seals.items()},
                    "models_observed": {a: sorted(m) for a, m in self.observed.items()},
                    "seats": {a: s["seat"] for a, s in self.lineage.seats.items()},
                    "bodies": {a: b["hash"] for a, b in self.body_seals.items()},
                    "peer_refusals": {a: s["n"] for a, s in self._peer_refusals.items()}}
