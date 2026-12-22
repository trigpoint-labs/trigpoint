# SPDX-License-Identifier: Apache-2.0
"""trigpoint-standby: a standby approver, which lifts a pause once or keeps it when the owner's rules hand it over.

A standby approver (DAEMON_SPEC D22). Not a daemon command: it holds an approver key, so it runs as its own user (or on
its own machine), with its own copy of standby.token, never with the daemon's state folder.

It reads the pause in force and the owner's signed hand-over rules from the daemon, judges them itself, and signs the
lift or keep the daemon built only when those rules hand the pause over. The daemon checks it all again, and the
approver's scope (the disc's ROLE-9) limits it to lift_once and keep_paused whatever this program does."""
import argparse
import sys
import time as _t

from .cli import _call


def main(argv=None):
    ap = argparse.ArgumentParser(prog="trigpoint-standby", description=__doc__.split("\n")[0])
    from . import __version__
    ap.add_argument("--version", action="version", version="trigpoint-standby " + __version__)
    ap.add_argument("--key", required=True, help="the standby's approver key (an es256 or ed25519 key file)")
    ap.add_argument("--token", required=True, help="this program's own copy of standby.token")
    ap.add_argument("--port", type=int, default=7781, help="the daemon's port (default 7781)")
    ap.add_argument("--once", action="store_true", help="look once, then stop")
    ap.add_argument("--every", type=int, default=60, help="seconds between looks")
    a = ap.parse_args(argv)
    a.state = None
    return standby_loop(a)


def standby_loop(a):
    """A standby approver: it reads the pause and the owner's hand-over rules from the daemon, and signs the lift or
    keep the daemon builds, only when those rules hand the pause over. The daemon checks it all again, and the
    approver's scope (the disc's ROLE-9) limits it to lift_once and keep_paused whatever this program does."""
    import time as _t
    from trigpoint_disc import approval as A
    from trigpoint_disc import roles as R
    tf, port = a.token, a.port
    key = R.LocalKey.from_file(a.key)
    if not a.once:
        print("standby approver %s:%s looking every %d s at the daemon on port %d" % (
            key.kind, key.fingerprint, max(5, a.every), port), flush=True)
    while True:
        try:
            if look(a, key, tf, port) == "not-a-standby":
                # a key the roles don't name as a standby (the owner key, a full approver's) is never kept loaded
                # beside the agent: the program stops at once (round 12 stranger L9)
                print("refused: --key %s isn't a standby approver's key yet (an approver the owner scoped to lift_once "
                      "and keep_paused). If add-standby made it, the owner key's approval of it hasn't been recorded: "
                      "approve the roles decision add-standby wrote (trigpoint-disc approve), then trigpoint-daemon "
                      "owner-approval FILE. This program stops." % a.key, file=sys.stderr)   # round 16 reader L4
                return 2
        except Exception as e:                           # a reply cut short, not JSON: it goes on looking (round 10 L3)
            if a.once:
                print("the daemon's answer couldn't be read (%s)" % type(e).__name__)
                return 1
            print("the daemon's answer couldn't be read; looking again in %d s" % max(5, a.every), flush=True)
        except SystemExit:
            # a daemon restarting, an approval overtaken: said, and the standby goes on looking (round 8 reader M4)
            if a.once:
                return 1
            print("the daemon didn't answer or refused that; looking again in %d s" % max(5, a.every), flush=True)
        if a.once:
            return 0
        _t.sleep(max(5, a.every))


def look(a, key, tf, port):
    import hashlib
    import json
    import time as _t
    from trigpoint_disc import approval as A
    from . import standby as SB
    v = _call(a.state, "POST", "standby/view", {}, token_file=tf, port=port, header="standby")
    if "standby_keys" in v and "%s:%s" % (key.kind, key.fingerprint) not in v["standby_keys"]:
        return "not-a-standby"
    if not v.get("decision"):
        why = "not paused" if not v.get("paused") else v.get("why_not") or "nothing to sign"
        if not a.once and why != getattr(a, "_last_why", None):
            # said when it changes, so its log shows what it is waiting for (round 16 stranger L4)
            print("%s: nothing to do: %s" % (_t.strftime("%H:%M:%S UTC", _t.gmtime()), why), flush=True)
            a._last_why = why
        if a.once:
            print("nothing to do: %s" % ("not paused" if not v.get("paused") else v.get("why_not") or
                                         ("the owner's rules don't hand this pause over now" if v.get("standby")
                                          is not None
                                          else "no hand-over rules are signed, so the standby never acts")))
        return
    d = v["decision"]
    h = A.decision_hash(d)
    # the pause this signs is read from its own row, checked against the digest the decision names: what kind of
    # pause it is (its limit, its job, by hand or not) is never taken on the daemon's word (round 8 reader L1). The
    # rules and the limits come from the daemon's view of the signed limits, and the daemon checks them all again
    line = v.get("pause_line") or ""
    if "sha256:" + hashlib.sha256(line.encode()).hexdigest() != d.get("pause_row"):
        print("refused: the pause the daemon showed isn't the one its decision names; signing nothing")
        return
    row = json.loads(line)
    data = row.get("data") or {}
    from trigpoint_disc import fmt
    pause = dict(v.get("pause") or {}, limit=data.get("limit"), job=data.get("job"), reason=data.get("reason", ""),
                 period=data.get("period"), since=fmt.time_seconds(row.get("time")) or _t.time(),
                 signed_at_pause=data.get("signed"))
    due = SB.due(v.get("standby"), pause, _t.time())
    want = "lift" if SB.liftable(pause, v.get("signed")) else "keep"
    if not due or d.get("item") != want or h.hex() != v["decision_hash"] or d.get("target") != "latch":
        return
    out = _call(a.state, "POST", "standby/approve", {"hash": h.hex(), "approval": key.approve(h)},
                token_file=tf, port=port, header="standby")
    print("%s: %s: %s (daemon row %d)" % (_t.strftime("%H:%M:%S UTC", _t.gmtime()),
                                          "lifted once" if want == "lift" else "kept paused", due, out["seq"]),
          flush=True)

if __name__ == "__main__":
    sys.exit(main())
