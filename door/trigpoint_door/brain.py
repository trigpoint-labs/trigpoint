# SPDX-License-Identifier: Apache-2.0
"""The brain gate (v0.5): the door checks the model side as well as the body side.

Per agent, in the door's config under "brain":
  allow     model ids (or glob patterns) the body may ask for. Anything else: that call is refused.
  observed  for each allowed id, the ids the upstream may answer as (globs). Default: the id asked for, or a
            dated version of it. Anything else is a brain mismatch and trips the latch.
  pins      request settings the body must keep: {"temperature": {"max": 1}, "provider": {"equals": {...}},
            "max_out": {"max": 8000}, "thinking": {"absent": true}}. A request outside them is refused.
  probes    a sealed probe set the door sends itself, on a schedule, with its own key. Probes with an exact
            expected answer must keep giving it; a shift in the others is reported, and past a share it trips.

The brain record is the config above plus the probe set's hash. It is sealed with a signed operator token and
written to the log. A door that starts with a brain record that differs from the last seal treats that as a
brain change without a re-seal: every agent it names is paused until the operator seals the new record.
A seal is a re-seal in the Book's sense: the before and after are both in the log.
"""
import fnmatch, json

from .store import canon, sha256_hex


def brain_cfg(cfg, agent):
    return ((cfg.get("agents") or {}).get(agent) or {}).get("brain") or {}


def probe_set(bcfg):
    p = bcfg.get("probes") or {}
    items = p.get("items")
    if items is None and p.get("file"):
        with open(p["file"]) as f:
            items = json.load(f)
    return items or []


def brain_hash(bcfg):
    rec = {k: bcfg.get(k) for k in ("allow", "observed", "pins")}
    rec["probe_set"] = sha256_hex(canon(probe_set(bcfg)))
    rec["probe_model"] = (bcfg.get("probes") or {}).get("model")
    return sha256_hex(canon(rec))


def _match(x, pats):
    return any(x == p or fnmatch.fnmatchcase(x, p) for p in pats)


def model_allowed(bcfg, model):
    allow = bcfg.get("allow")
    if not allow:
        return True
    return _match(model, allow)


def observed_ok(bcfg, asked, observed):
    if not observed:
        return True                    # an upstream that names no model can't be checked here; probes cover it
    pats = (bcfg.get("observed") or {}).get(asked)
    if pats is None:
        pats = [asked, asked + "-*", asked + ":*"]
        if "/" in asked:               # a router's id, answered as the provider's own id
            tail = asked.split("/", 1)[1]
            pats += [tail, tail + "-*"]
    return _match(observed, pats)


def check_pins(bcfg, facts):
    """None, or (setting, why) for the first pin the request breaks."""
    pins = bcfg.get("pins") or {}
    params = dict(facts.get("params") or {})
    params["max_out"] = facts.get("max_out")
    for name, rule in pins.items():
        present = name in params and params[name] is not None
        v = params.get(name)
        if rule.get("absent") and present:
            return name, "must not be set"
        if rule.get("required") and not present:
            return name, "must be set"
        if "equals" in rule and present and canon(v) != canon(rule["equals"]):
            return name, "differs from the pinned value"
        if "equals" in rule and not present and rule.get("required", True):
            return name, "must be set to the pinned value"
        if "max" in rule and present:
            try:
                if float(v) > float(rule["max"]):
                    return name, f"above {rule['max']}"
            except (TypeError, ValueError):
                return name, "not a number"
        if "min" in rule and present:
            try:
                if float(v) < float(rule["min"]):
                    return name, f"below {rule['min']}"
            except (TypeError, ValueError):
                return name, "not a number"
    return None


def probe_body(wire, model, item, params):
    msgs = item["messages"]
    if wire == "anthropic":
        body = {"model": model, "max_tokens": params.get("max_tokens", 64), "messages": msgs}
        if item.get("system"):
            body["system"] = item["system"]
    else:
        m = ([{"role": "system", "content": item["system"]}] if item.get("system") else []) + msgs
        body = {"model": model, "max_tokens": params.get("max_tokens", 64), "messages": m}
    for k in ("temperature", "top_p", "seed", "provider"):
        if k in params:
            body[k] = params[k]
    return body


def compare(baseline, now, drift_pause=0.5):
    """baseline/now: {probe id: {"exact": bool|None, "ans": hash, "model": id}}. Returns verdict dict."""
    failed, changed, models, unanswered = [], [], set(), []
    for pid, r in now.items():
        if r.get("unanswered"):
            unanswered.append(pid)                   # logged, never counted as a failure or a model change
            continue
        models.add(r.get("model"))
        if r.get("exact") is False:
            failed.append(pid)
        b = baseline.get(pid)
        if b and not b.get("unanswered") and b.get("exact") is None and r.get("exact") is None and b.get("ans") != r.get("ans"):
            changed.append(pid)
    free = [p for p, r in now.items() if r.get("exact") is None and not r.get("unanswered")]
    share = len(changed) / len(free) if free else 0.0
    base_models = {b.get("model") for b in baseline.values() if not b.get("unanswered")}
    # Hard: an exact probe failed, or a different model answered. Free-text answers are compared by hash, and a hosted
    # model rewords them from run to run even at temperature 0, so a change there is a drift *reading*, not proof.
    hard = bool(failed) or (bool(baseline) and bool(models) and bool(base_models) and models != base_models)
    drift = share > drift_pause
    return {"failed": failed, "changed": changed, "changed_share": round(share, 3),
            "models": sorted(m for m in models if m), "baseline_models": sorted(m for m in base_models if m),
            "trip": hard, "drift": drift, "unanswered": unanswered}
