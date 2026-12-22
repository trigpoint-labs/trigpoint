# SPDX-License-Identifier: Apache-2.0
"""The standby approver's hand-over rules: a `standby` block in the owner-signed limits (DAEMON_SPEC D22).

The standby is an approver like a phone: its key is in the roles, with a scope the owner set (ROLE-9), lift_once and
keep_paused only. It may lift a pause once, inside limits the owner already signed, or keep it; never anything else.
When it steps in is the owner's, signed with the limits:

    "standby": {"tz": "UTC", "quiet_from": 1320, "quiet_to": 420,
                "wait_min": 60, "urgent_min": 10, "urgent_jobs": ["trip"]}

quiet_from and quiet_to are minutes after midnight in tz, 0 to 1439 (22:00 to 07:00 above); quiet_to's own minute isn't
quiet, so 0 to 1439 leaves out 23:59: v0.1 has no "all day" setting. A pause that has waited wait_min
minutes unanswered, or urgent_min for a job named urgent, is handed over too. With no standby block, nothing approves
itself, however long it waits. The daemon judges these when the standby's approval comes in; the standby's own
program judges them the same way before it signs (the same function).
"""
import datetime as dt

FIELDS = {"tz": str, "quiet_from": int, "quiet_to": int, "wait_min": int, "urgent_min": int, "urgent_jobs": list}
DEFAULT_WAIT, DEFAULT_URGENT = 60, 10


def standby_problem(b):
    if not isinstance(b, dict):
        return "standby is a block of hand-over rules"
    for k, v in b.items():
        if k not in FIELDS:
            return "standby.%s isn't a hand-over rule the daemon knows (%s)" % (str(k)[:40], ", ".join(FIELDS))
        if FIELDS[k] is int and (not isinstance(v, int) or isinstance(v, bool) or v < 0):
            return "standby.%s is a whole number from 0" % k
    for k in ("quiet_from", "quiet_to"):
        if k in b and b[k] >= 1440:
            return "standby.%s is minutes after midnight, below 1440" % k
    if ("quiet_from" in b) != ("quiet_to" in b):
        return "standby's quiet hours need both quiet_from and quiet_to"
    if "quiet_from" in b and b["quiet_from"] == b["quiet_to"]:
        # equal: no minute is quiet, so nothing would hand over then (round 18 reader L4)
        return "standby's quiet hours start and end at the same minute, so they hold no time"
    if "quiet_from" in b and "tz" not in b:
        # signed with the hours, so nothing unsigned can move them (round 13 reader L5, round 14 red team M1)
        return "standby's quiet hours name their time zone too (tz, e.g. UTC), signed with them"
    if "tz" in b:
        if not isinstance(b["tz"], str):
            return "standby.tz is a time zone name"
        try:
            _zone(b["tz"])
        except Exception:
            return "standby.tz %r isn't a time zone this machine knows" % b["tz"][:60]
    if "urgent_jobs" in b and not (isinstance(b["urgent_jobs"], list) and
                                   all(isinstance(j, str) for j in b["urgent_jobs"])):
        return "standby.urgent_jobs is a list of job names"
    return None


def _zone(name):
    from zoneinfo import ZoneInfo
    return ZoneInfo(name)


def local_minutes(b, now):
    """Minutes after midnight, now, in the block's time zone (UTC if it names none)."""
    tz = _zone(b["tz"]) if b.get("tz") else dt.timezone.utc
    t = dt.datetime.fromtimestamp(now, tz)
    return t.hour * 60 + t.minute


def in_quiet(b, now):
    if "quiet_from" not in b:
        return False
    # the zone is the signed block's own: nothing unsigned moves the hours (round 14 red team M1)
    m, a, z = local_minutes(b, now), b["quiet_from"], b["quiet_to"]
    return a <= m < z if a <= z else (m >= a or m < z)


def due(b, pause, now):
    """Why the standby may act on this pause now, as a short reason, or None. b: the standby block (None: no standby,
    so never). pause: {"since": seconds, "job": name or None}."""
    if not isinstance(b, dict) or standby_problem(b) or pause.get("kept_by_owner") or pause.get("held_by_hand"):
        # no standby, rules it can't read (signed outside the page: round 18 reader L6), or the owner signed to keep
        # it (round 7 M4)
        return None
    if in_quiet(b, now):
        return "quiet hours"
    waited = (now - pause["since"]) / 60.0
    urgent = b.get("urgent_jobs") if isinstance(b.get("urgent_jobs"), list) else []
    if pause.get("job") and pause["job"] in urgent and \
            waited >= b.get("urgent_min", DEFAULT_URGENT):
        return "an urgent job's pause, unanswered %s" % _mins(int(waited))
    if waited >= b.get("wait_min", DEFAULT_WAIT):
        return "unanswered %s" % _mins(int(waited))
    return None


def next_due(b, pause, now):
    """When the owner's rules next hand this pause over, as (seconds, reason), or None if they never will: the first
    minute due() says yes, found by asking due() itself, so the two never disagree, clocks changing included (round 17
    stranger L5, round 18 reader L4 and L5). Looked for over the next eight days."""
    if not isinstance(b, dict) or standby_problem(b) or pause.get("kept_by_owner") or pause.get("held_by_hand"):
        return None
    t = now - now % 60 + 60
    for _ in range(8 * 1440):
        why = due(b, pause, t)
        if why:
            return t, ("quiet hours begin" if why == "quiet hours" else why)
        t += 60
    return None


def when_text(b, at):
    """A time the standby may act, with its date, in its rules' own zone (UTC if they name none)."""
    zone = b.get("tz") if isinstance(b, dict) and isinstance(b.get("tz"), str) and b.get("tz") else "UTC"
    try:
        tz = _zone(zone) if zone != "UTC" else dt.timezone.utc
    except Exception:
        zone, tz = "UTC", dt.timezone.utc
    return dt.datetime.fromtimestamp(at, tz).strftime("%a %d %b %H:%M ") + zone


def _mins(n):
    return "1 minute" if n == 1 else "%d minutes" % n          # round 18 stranger L10


def signed(caps, limit, job):
    """True if the owner's signed limits name this limit (a default the daemon holds is not one the owner signed)."""
    if not isinstance(caps, dict):
        return False
    from .tools import LIMITS as TOOL_LIMITS
    if limit in TOOL_LIMITS:                             # read only where the gate reads it (round 13 red team L1)
        t = caps.get("tools")
        return isinstance(t, dict) and isinstance(t.get("limits"), dict) and limit in t["limits"]
    if limit in caps:
        return True
    j = (caps.get("jobs") or {}).get(job) if job else None
    if isinstance(j, dict) and limit in j:
        return True
    t = caps.get("tools")
    return isinstance(t, dict) and isinstance(t.get("limits"), dict) and limit in t["limits"]


# Limits a pause can be lifted past once and the agent goes on: a minute's burst of tool calls. The standby's lift of
# one waives it for the rest of its period (the run, or the UTC day with no run open), as an owner's lift does, so the
# agent carries on to the end of its run (Amendment 11, 3 Dec 2026; before it, the lift waived nothing and the next
# minute's burst paused again). Every other limit the standby keeps, for a person (round 8 reader L11).
ONE_SHOT = ("calls_per_min",)


def liftable(pause, caps=None):
    """A pause the standby may lift once: one the limits made, for a limit the owner signed (round 7 M3) that a lift
    can help (ONE_SHOT), not lifted by a standby before in its period (M2). A pause by hand waits for a person."""
    return pause.get("limit") in ONE_SHOT and not str(pause.get("reason", "")).startswith("paused by hand") and \
        signed(caps, pause["limit"], pause.get("job")) and not pause.get("lifted_before") and \
        pause.get("signed_at_pause") != 0                # a default when it paused stays a default (round 14 M1)
