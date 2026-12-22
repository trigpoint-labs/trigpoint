#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The outside review of 12 Dec, the door's side. No model, no spend.

H2 a request whose max output setting isn't a number is refused with a refusal row, told to the daemon
M1 a paid reply whose accounting raised still settles the daemon's hold (no reply read: counted at the hold)
M2 a call the peer helper couldn't place is told to the daemon too, not only written to the door's own log
M5 the wall's start check reads the table's rules, not only its name: a flushed table, a rule added, or another
   user's rules fail it
"""
import json, os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
from trigpoint_door import core  # noqa: E402
import scripted_upstream as SU  # noqa: E402
import test_v05 as V  # noqa: E402

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  %s" % str(detail)[:400]), flush=True)


def told(door):
    """What report_refusal was given, kept in place of the daemon link."""
    door._told = []
    door.report_refusal = lambda agent, kind, kw: door._told.append((agent, kind, dict(kw)))
    return door._told


def h2(up_port):
    d = tempfile.mkdtemp(prefix="door-h2-")
    try:
        cfg = V.make_cfg(d, up_port, mode="watch", agent_extra={"envelope": {"per_call_out": 8000}})
        run = V.Running(cfg)
        try:
            t = told(run.door)
            for mo in ("lots", [1], {"n": 1}, True):
                st, body = V.post(cfg["port"], "main", V.oai([{"role": "user", "content": "q"}], max_tokens=mo))
            rows = [r for r in V.rows(run.door, "call_refused") if "must be a number" in (r.get("why") or "")]
            check("H2 a max output that isn't a number: refused, a refusal row each time in the door's log",
                  "must be a number" in (body.decode("utf-8", "replace") if isinstance(body, bytes) else json.dumps(body)) and len(rows) == 4, (st, body, len(rows)))
            tk = [x for x in t if x[1] == "call_refused" and "must be a number" in (x[2].get("why") or "")]
            check("H2 and each told to the daemon", len(tk) == 4, t)
        finally:
            run.stop()
    finally:
        shutil.rmtree(d, ignore_errors=True)


class FakeLink:
    def __init__(self):
        self.settled, self.released = [], []

    def check(self, model, max_out):
        return {"h": "x"}, None

    def settle(self, hold, usd, out_tokens=None, cut=None):
        self.settled.append((hold, usd))

    def release(self, hold):
        self.released.append(hold)

    def _post(self, what, body):
        return {"ok": True}


def m1(up_port):
    d = tempfile.mkdtemp(prefix="door-m1-")
    try:
        cfg = V.make_cfg(d, up_port, mode="watch")
        run = V.Running(cfg)
        try:
            link = FakeLink()
            run.door.link = link
            real = run.door._on_reply

            def boom(*a, **k):
                raise RuntimeError("an accounting fault")
            run.door._on_reply = boom
            try:
                V.post(cfg["port"], "main", V.oai([{"role": "user", "content": "q"}], max_tokens=16))
            except Exception:
                pass                                     # the reply is cut off with the fault: what is counted matters
            finally:
                run.door._on_reply = real
            import time
            for _ in range(50):
                if link.settled:
                    break
                time.sleep(0.1)
            check("M1 a paid reply whose accounting raised settles the daemon's hold, at the hold (no reply read)",
                  link.settled == [({"h": "x"}, None)] and not run.door._daemon_holds,
                  (link.settled, link.released, run.door._daemon_holds))
        finally:
            run.stop()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def m2(up_port):
    d = tempfile.mkdtemp(prefix="door-m2-")
    try:
        cfg = V.make_cfg(d, up_port, mode="watch")
        run = V.Running(cfg)
        try:
            t = told(run.door)
            for _ in range(3):
                run.door.note_peer_refusal("twin", "main", "the peer helper gave no answer")
            run.door.flush_peer_refusals(force=True) if "force" in run.door.flush_peer_refusals.__code__.co_varnames \
                else run.door.flush_peer_refusals()
            n = sum(1 for x in t if x[1] == "call_refused")
            check("M2 calls the peer helper couldn't place are told to the daemon", n >= 1, t)
        finally:
            run.stop()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def m5():
    import importlib.machinery, importlib.util
    path = os.path.join(HERE, "deploy", "agent-wall-check")
    loader = importlib.machinery.SourceFileLoader("agent_wall_check", path)
    spec = importlib.util.spec_from_loader("agent_wall_check", loader)
    wc = importlib.util.module_from_spec(spec)
    loader.exec_module(wc)
    good = """table inet trigpoint_door_wall {
\tchain out {
\t\ttype filter hook output priority filter; policy accept;
\t\tmeta skuid 30034 oifname "lo" ip daddr 127.0.0.1 tcp dport { 782, 784 } accept
\t\tmeta skuid 30034 oifname "lo" ip daddr 127.0.0.1 tcp dport 788 meta mark set 0x00000788 accept
\t\tmeta skuid 30034 counter packets 52 bytes 3120 drop
\t\tmeta skuid 30035 oifname "lo" ct direction reply accept
\t\tmeta skuid 30035 oifname "lo" ip daddr 127.0.0.53 meta l4proto { tcp, udp } th dport 53 accept
\t\tmeta skuid 30035 oifname "lo" ip daddr 127.0.0.1 tcp dport 782 accept
\t\tmeta skuid 30035 oifname "lo" counter packets 0 bytes 0 drop
\t\tmeta skuid 30035 ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 168.63.129.16, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3 } counter packets 0 bytes 0 drop
\t\tmeta skuid 30035 ip6 daddr { ::/96, ::ffff:0.0.0.0/96, ::ffff:0:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48, 100::/63, 2001::/23, 2001:db8::/32, 2002::/16, 3fff::/20, 5f00::/16, fc00::/7, fe80::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff } counter packets 0 bytes 0 drop
\t\tmeta skuid 30035 meta l4proto tcp accept
\t\tmeta skuid 30035 counter packets 0 bytes 0 drop
\t}
}
"""
    P = lambda t: wc.problem(t, "agent", 30034, "trigpoint-egress", 30035)
    check("M5 the wall as loaded passes (uid or name)", P(good) is None and
          P(good.replace("skuid 30034", "skuid agent").replace("skuid 30035", "skuid trigpoint-egress")) is None,
          P(good))
    flushed = "table inet trigpoint_door_wall {\n\tchain out {\n\t\ttype filter hook output priority filter; " \
              "policy accept;\n\t}\n}\n"
    added = good.replace("\t\tmeta skuid 30034 counter", "\t\tmeta skuid 30034 tcp dport 443 accept\n\t\tmeta skuid 30034 counter")
    other = good.replace("30034", "1000")
    no_drop = good.replace(" counter packets 52 bytes 3120 drop", " counter packets 52 bytes 3120 accept")
    old = "\n".join(ln for ln in good.splitlines() if "30035" not in ln and "788" not in ln) + "\n"
    no_788 = good.replace("\t\tmeta skuid 30034 oifname \"lo\" ip daddr 127.0.0.1 tcp dport 788 meta mark set 0x00000788 accept\n", "")
    opened = good.replace("192.168.0.0/16, ", "")
    swapped = good.replace("\t\tmeta skuid 30035 meta l4proto tcp accept\n\t\tmeta skuid 30035 counter packets 0 bytes 0 drop",
                           "\t\tmeta skuid 30035 counter packets 0 bytes 0 drop\n\t\tmeta skuid 30035 meta l4proto tcp accept")
    bad = [("missing", ""), ("flushed", flushed), ("a rule added", added), ("another user's", other),
           ("the drop made an accept", no_drop), ("the wall before the allowlist", old), ("788 missing", no_788),
           ("a private range opened", opened), ("the proxy's rows reordered", swapped)]
    got = {n: P(t) for n, t in bad}
    check("M5 a missing, flushed or changed wall fails the check", all(got.values()), got)


def main():
    m5()
    up_port = V.free_port()
    up = SU.start(up_port)
    try:
        h2(up_port)
        m1(up_port)
        m2(up_port)
    finally:
        up.shutdown(); up.server_close()
    fails = [n for n, ok in RESULTS if not ok]
    print("%d/%d passed" % (len(RESULTS) - len(fails), len(RESULTS)))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
