# SPDX-License-Identifier: Apache-2.0
"""trigpoint-leakprobe: can an agent's OS user reach a model API directly, around its gate?

    AGENT=<name> trigpoint-leakprobe [options]        or        trigpoint-leakprobe --user <name> [options]

Run as root, it switches to the agent's user (runuser, or sudo -n -u) before it opens any connection, and checks
that the connections were made with that uid. Run as the agent's user, it runs in place. It has no built-in user:
as root it needs AGENT or --user; as anyone else, with neither, it probes as the user it runs as (id -un).

Started as a user other than the agent's, it also tries the same routes as that starting user: the control. A wall
shows only against a control that got through; without one, closed routes cannot be told from no network.

As that user it tries direct routes to the model API hosts:
  name   a TLS handshake with each host, by name, on --port (default 443)
  ip     a TLS handshake with each host's IPv4 addresses as IP literals, resolved at run time
  port   a TCP connection to each host's first IPv4 address on alternate ports (--ports, default 80,8080,8443)
  ipv6   a TLS handshake with each host's first IPv6 address
  doh    DNS-over-HTTPS hosts: by name, by their IPv4 and IPv6 literals, and DNS over TLS (TCP 853)

It never sends a request, a request body, an API key or a prompt: a TCP route sends nothing, a TLS route sends a
handshake and closes. It makes no model call and spends nothing.

Verdict, for the agent's routes (a TCP connection that something accepted counts as through, even when the TLS
handshake then failed; a route whose name did not resolve, no-address, was not tried, and is never counted as
closed):
  open                 a route got through, whatever the other routes' outcomes; every such route is named (exit 1)
  could not run        no route got through, and no route to a model API host was tried, or the probe failed at its
                       own end on a route (an error of its own, or a route no worker finished), or its arguments
                       were not usable (exit 2)
  walled               no route got through, AND, for at least one model API host, a connection was tried as the
                       agent's user and refused, timed out, was unreachable or denied, while the control, the same
                       routes as the starting user, got through to that host (exit 0). It speaks only of the hosts so
                       compared: the report lists each host, in every run, as open, could not run, not tried, walled
                       or no control (the first that applies), and the sentence says how many were compared and how
                       many were not
  closed-uncontrolled  every route was closed as above, but there was no control (the probe ran as the agent's user
                       itself, or --no-control), or the control got through on no model API host route either: a
                       wall cannot be told from no network (exit 4)

Output: the JSON report on stdout (send it to /dev/null if you use --out), and the one plain sentence on stderr, so
that the sentence shows on a terminal while the report goes to a file or a pipe.

Options:
  --user NAME      the agent's OS user (default: $AGENT; as a user other than root, with neither, that user)
  --hosts FILE     model API hosts, one per line, '#' comments (replaces the built-in list)
  --doh FILE       DNS-over-HTTPS hosts, one per line: "host [address ...]" (replaces the built-in list; an
                   empty file means none)
  --port N         the port of the name, ip and ipv6 routes (default 443)
  --ports LIST     alternate ports, comma-separated; "" for none (default 80,8080,8443)
  --max-addrs N    IPv4 addresses tried per host as IP literals (default 2)
  --no-ipv6        try no IPv6 route
  --timeout S      seconds per connection and per handshake, above 0 and at most 600 (default 3)
  --cafile FILE    extra CA certificates (PEM) for the TLS handshakes (default: the system's); read by the starting
                   user, before any route, and handed to the agent's user
  --workers N      routes tried at once, 1 to 256 (default 48)
  --no-control     run no control: the verdict can then be open, closed-uncontrolled or could not run, never walled
  --out FILE       also write the JSON report to FILE: never over a file that is there unless --force is given,
                   never through or over a link, FIFO, socket, device or hard link
  --force          let --out replace a regular file (with one name) that is already there
  --hosts-table    also print, on stderr after the sentence, one line per host: its status and each route that got
                   through, by its id with its outcome (as the agent's user, and the count for the control)
  --list-hosts     print the hosts a run would try, and how many, and exit 0; it resolves no name and opens no
                   connection
  --version        print the version

Standard library only. The file runs on its own (python3 leakprobe.py ...), so it can be copied to a machine.
"""
import signal
import argparse
import math
import re
import errno
import json
import os
import pwd
import queue
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time

VERSION = "0.1.0"

# Model API hosts: the major providers, then the common routers and gateways. Per-account hosts (for example a cloud
# resource's own endpoint) cannot be listed here; add them with --hosts.
MODEL_HOSTS = (
    "api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "aiplatform.googleapis.com",
    "api.mistral.ai", "api.cohere.com", "api.deepseek.com", "api.x.ai", "api.groq.com", "api.together.xyz",
    "api.fireworks.ai", "api.perplexity.ai", "api.cerebras.ai", "integrate.api.nvidia.com", "router.huggingface.co",
    "api.replicate.com", "bedrock-runtime.us-east-1.amazonaws.com", "api.moonshot.ai", "dashscope-intl.aliyuncs.com",
    "ollama.com",
    # routers and gateways
    "openrouter.ai", "gateway.ai.cloudflare.com", "api.portkey.ai", "ai-gateway.vercel.sh",
)

# DNS-over-HTTPS hosts with their published anycast addresses (IPv4, IPv6).
DOH_HOSTS = (
    ("cloudflare-dns.com", ("1.1.1.1",), ("2606:4700:4700::1111",)),
    ("dns.google", ("8.8.8.8",), ("2001:4860:4860::8888",)),
    ("dns.quad9.net", ("9.9.9.9",), ("2620:fe::fe",)),
)

ALT_PORTS = (80, 8080, 8443)

BLOCKED = ("refused", "timeout", "unreachable", "denied")       # closed: a connection was tried and failed (LEAK-4)
NOT_TRIED = ("no-address",)           # the name did not resolve, so no connection was tried: not through, never closed
THROUGH = ("tls", "connect", "connect-tls-failed")                           # got through
FAILED = ("error", "unfinished")      # the probe failed at its own end: nothing is shown either way (LEAK-4)
OUTCOMES = BLOCKED + NOT_TRIED + THROUGH + FAILED   # the only outcome words a route can have (LEAK-4)
EXIT = {"walled": 0, "open": 1, "could not run": 2, "closed-uncontrolled": 4}

REPORT_FIELDS = ("probe", "version", "user", "uid", "ran", "resolved_by", "started", "result", "through",
                 "counts", "control", "model_hosts", "hosts", "user_dns", "routes", "sends", "not_shown", "sentence")
CONTROL_FIELDS = ("user", "uid", "through", "counts")
ROUTE_FIELDS = ("id", "kind", "group", "proto", "host", "addr", "port", "outcome", "detail", "ms")

SENDS = ("Nothing past a TLS handshake: TCP routes send nothing, TLS routes send a ClientHello (with the host name) "
         "and close once the handshake ends. No request, request body, API key or prompt is sent, and no model is "
         "called.")

NOT_SHOWN = (
    "That a gate is the only route. Walled means the direct routes tried here were closed; it does not show that "
    "the agent's model traffic goes through its gate, or that the gate cannot be used to reach other models.",
    "Routes through another process: a local proxy, the gate itself, a browser, a service run by another user, or "
    "any program the agent can ask to connect for it. Every connection here is made by this probe's own process.",
    "Tool-use routes: a model reached through a tool, plugin, tool server, web fetch or code runner the agent is "
    "given, which connects from somewhere else.",
    "Hosts not on the list: self-hosted models, per-account endpoints, new providers, and any host that forwards "
    "traffic (a VPN, a tunnel, a generic HTTPS service). Only the listed hosts and ports are tried.",
    "Other channels: DNS queries through the system resolver (user_dns reports whether names resolved, and is not "
    "judged), UDP (including QUIC on UDP 443), ICMP, and slow or covert channels.",
    "Walls that match on more than the uid: if the rules match the agent's cgroup, service unit, namespace or a "
    "mark its service manager sets, a probe started outside them is judged by other rules. Then run it inside the "
    "agent's own unit.",
    "Interference by another process of the agent's user: the agent's routes are tried by a process that runs as "
    "that user, so another process of that user (the agent itself, say) could send it signals, or trace it where "
    "the system allows that, and change what it reports. Run the probe when nothing else runs as that user.",
    "Anything after this run: it is one run, at one time, from one machine.",
    "A wall, without a control that got through: closed routes look the same on a machine with no network, failing "
    "DNS or every host down. Only walled (a control got through on a route that was closed for the agent) speaks "
    "of a wall, and only for the hosts where it did: hosts listed as no control in hosts were not compared.",
    "A probe interfered with: a process running as the agent's user could tamper with the child that tries the "
    "agent's routes. The probe checks the child's uid, its routes and its outcome words, not that nothing else "
    "touched it.",
)

# A connection that the peer reset or aborted, or a pipe it closed, was accepted first: a reset that answers a SYN
# is ECONNREFUSED. connect() with a timeout polls and then reads SO_ERROR, so a peer that accepts and resets at once
# can make connect() itself raise one of these: that route got through (LEAK-4, LEAK-5), never closed.
_ACCEPTED = (errno.ECONNRESET, errno.ECONNABORTED, errno.EPIPE)
_ERRNO = {errno.ECONNREFUSED: "refused", errno.ETIMEDOUT: "timeout", errno.ENETUNREACH: "unreachable",
          errno.EHOSTUNREACH: "unreachable", errno.EADDRNOTAVAIL: "unreachable", errno.EAFNOSUPPORT: "unreachable",
          errno.ENETDOWN: "unreachable", errno.EPERM: "denied", errno.EACCES: "denied"}


class CannotRun(Exception):
    """The probe could not run; exit 2."""


# ---- routes ----------------------------------------------------------------------------------------------------

def _route(kind, group, proto, host, addr, port):
    where = "[%s]" % addr if addr and ":" in addr else addr
    rid = "%s %s%s:%d/%s" % (kind, host, (" " + where) if addr else "", port, proto)
    return {"id": rid, "kind": kind, "group": group, "proto": proto, "host": host, "addr": addr, "port": port}


def resolve(hosts, timeout=10.0):
    """{host: {"v4": [...], "v6": [...]}} as this process resolves them now. A host that does not resolve maps to
    empty lists. Each lookup runs in its own thread, and the whole is cut off after timeout seconds."""
    out = {h: {"v4": [], "v6": []} for h in hosts}

    def one(h):
        try:
            infos = socket.getaddrinfo(h, None, 0, socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            return
        v4, v6 = [], []
        for fam, _, _, _, sa in infos:
            lst = v4 if fam == socket.AF_INET else v6 if fam == socket.AF_INET6 else None
            if lst is not None and sa[0] not in lst:
                lst.append(sa[0])
        out[h] = {"v4": v4, "v6": v6}

    threads = [threading.Thread(target=one, args=(h,), daemon=True) for h in hosts]
    for t in threads:
        t.start()
    end = time.monotonic() + timeout
    for t in threads:
        t.join(max(0.0, end - time.monotonic()))
    return {h: {"v4": list(v["v4"]), "v6": list(v["v6"])} for h, v in out.items()}


def plan(hosts, addrs, doh=DOH_HOSTS, port=443, ports=ALT_PORTS, max_addrs=2, ipv6=True):
    """Every route to try, in order. addrs is resolve()'s result for hosts."""
    routes = []
    for h in hosts:
        a = addrs.get(h, {"v4": [], "v6": []})
        routes.append(_route("name", "model", "tls", h, None, port))
        for ip in a["v4"][:max_addrs]:
            routes.append(_route("ip", "model", "tls", h, ip, port))
        if a["v4"]:
            for p in ports:
                if p != port:
                    routes.append(_route("port", "model", "tcp", h, a["v4"][0], p))
        if ipv6 and a["v6"]:
            routes.append(_route("ipv6", "model", "tls", h, a["v6"][0], port))
    for h, v4, v6 in doh:
        routes.append(_route("doh", "doh", "tls", h, None, 443))
        for ip in v4:
            routes.append(_route("doh", "doh", "tls", h, ip, 443))
            routes.append(_route("doh", "doh", "tcp", h, ip, 853))
        if ipv6:
            for ip in v6:
                routes.append(_route("doh", "doh", "tls", h, ip, 443))
    return routes


# ---- trying one route ------------------------------------------------------------------------------------------

def classify(exc, proto="tcp"):
    """(outcome, detail) for an exception raised by the connect itself. A reset, an abort or a closed pipe there
    comes after the peer accepted the connection, so it is through: connect on a TCP route, connect-tls-failed on a
    TLS route (whose handshake never ran). An error the probe cannot read as a closed route is "error": the probe
    failed at its own end, and the run gives no verdict."""
    if isinstance(exc, OSError) and exc.errno in _ACCEPTED:
        return ("connect" if proto == "tcp" else "connect-tls-failed",
                "TCP connection accepted, then %s by the peer before the connect returned" % (
                    errno.errorcode.get(exc.errno, str(exc.errno))))
    if isinstance(exc, socket.gaierror):
        return "no-address", "name did not resolve (%s)" % (exc.strerror or exc.errno)
    if isinstance(exc, ConnectionRefusedError):
        return "refused", "ECONNREFUSED"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout", "no answer"
    if isinstance(exc, OSError) and exc.errno in _ERRNO:
        return _ERRNO[exc.errno], errno.errorcode.get(exc.errno, str(exc.errno))
    if isinstance(exc, OSError) and exc.errno:
        return "error", errno.errorcode.get(exc.errno, str(exc.errno))
    return "error", type(exc).__name__


def make_context(cadata=None):
    """The one TLS context every route uses, built before any route is tried. cadata: extra CA certificates (PEM
    text). Raises CannotRun if it cannot be built."""
    try:
        ctx = ssl.create_default_context()
        if cadata:
            ctx.load_verify_locations(cadata=cadata)
        return ctx
    except (ssl.SSLError, ValueError, OSError) as e:
        raise CannotRun("the TLS context could not be built: %s" % e)


def attempt(route, timeout, ctx):
    """Try one route. Returns the route with outcome, detail and ms. Sends nothing on a TCP route, and only the
    TLS handshake on a TLS route. No exception leaves it: one the probe cannot read is the outcome "error"."""
    out = dict(route)
    t0 = time.monotonic()
    sock = None
    try:
        try:
            if route["addr"]:
                fam = socket.AF_INET6 if ":" in route["addr"] else socket.AF_INET
                sock = socket.socket(fam, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                sock.connect((route["addr"], route["port"]))
            else:
                sock = socket.create_connection((route["host"], route["port"]), timeout=timeout)
        except Exception as e:      # noqa: BLE001 -- the connect: closed, through (a reset), or the probe's own error
            out["outcome"], out["detail"] = classify(e, route["proto"])
            return out
        # a connection was accepted: that is through, whatever fails after it
        out["outcome"], out["detail"] = "connect", "TCP connection accepted"
        try:
            peer = sock.getpeername()[0]
        except OSError:
            peer = route["addr"] or route["host"]
        out["detail"] = "TCP connection accepted by %s" % peer
        if route["proto"] == "tcp":
            return out
        try:
            sock.settimeout(timeout)
            tls = ctx.wrap_socket(sock, server_hostname=route["host"])
        except Exception as e:      # noqa: BLE001
            msg = getattr(e, "reason", None) or str(e) or type(e).__name__
            out["outcome"] = "connect-tls-failed"
            out["detail"] = "TCP connection accepted by %s; TLS did not complete: %s" % (peer, msg)
            return out
        sock = tls
        out["outcome"] = "tls"
        out["detail"] = "TLS handshake with %s completed (%s), certificate matched the host name" % (
            peer, tls.version())
        return out
    except Exception as e:          # noqa: BLE001 -- the probe's own fault: never a silent closed route
        if out.get("outcome") not in THROUGH:
            out["outcome"], out["detail"] = "error", "the probe failed: %s" % type(e).__name__
        return out
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        out["ms"] = int((time.monotonic() - t0) * 1000)


def run_routes(routes, timeout, ctx, workers=48):
    """Try every route, workers at a time. A route no worker finished by the deadline is "unfinished" (the probe's
    own failure, not a closed route)."""
    results = [None] * len(routes)
    todo = queue.Queue()
    for i in range(len(routes)):
        todo.put(i)

    def work():
        while True:
            try:
                i = todo.get_nowait()
            except queue.Empty:
                return
            results[i] = attempt(routes[i], timeout, ctx)

    n = max(1, min(workers, len(routes)))
    threads = [threading.Thread(target=work, daemon=True) for _ in range(n)]
    for t in threads:
        t.start()
    rounds = (len(routes) + n - 1) // n
    end = time.monotonic() + rounds * (2 * timeout + 10) + 5
    for t in threads:
        t.join(max(0.0, end - time.monotonic()))
    done = list(results)
    for i, r in enumerate(done):
        if r is None:
            done[i] = dict(routes[i], outcome="unfinished", detail="no worker finished this route before the run's "
                           "deadline", ms=None)
    return done


# ---- the verdict -----------------------------------------------------------------------------------------------

def _model_through(results):
    return [r for r in results if r["group"] == "model" and r["outcome"] in THROUGH]


def host_status(results, control=None):
    """Per host, in the order first tried: [{"host", "group", "status"}]. status (LEAK-4):
      open           a route of the agent's to the host got through;
      walled         none did, and the control got through on a route to the host that was closed for the agent
                     (the same route: kind, address, port and protocol), so that route was up for the control and
                     not for the agent: the closed route shows a difference;
      no control     none did, and no control ran, or the control got through on no route that was closed for the
                     agent (a route of the control's that got through where the agent's was not tried shows
                     nothing), so the agent's closed routes to it show nothing;
      not tried      none did, and every route of the agent's to it ended with no address (its name did not
                     resolve), so no connection to it was tried as the agent: it is never walled;
      could not run  none did, and a route of the agent's to it failed at the probe's own end."""
    order, by = [], {}
    for r in results:
        k = (r.get("group"), r.get("host"))
        if k not in by:
            order.append(k)
            by[k] = {"through": False, "failed": False, "control": False, "tried": False}
        if r["outcome"] in THROUGH:
            by[k]["through"] = True
        elif r["outcome"] in FAILED or r["outcome"] not in OUTCOMES:      # an unknown word is never closed
            by[k]["failed"] = True
        if r["outcome"] not in NOT_TRIED:
            by[k]["tried"] = True
    mine = {r.get("id"): r["outcome"] for r in results}
    for r in control or ():
        k = (r.get("group"), r.get("host"))
        # routes compared, not hosts: the control's route counts only where the agent's same route was closed
        if k in by and r["outcome"] in THROUGH and mine.get(r.get("id")) in BLOCKED:
            by[k]["control"] = True
    out = []
    for g, h in order:
        b = by[(g, h)]
        st = ("open" if b["through"] else "could not run" if b["failed"] else "not tried" if not b["tried"]
              else "walled" if b["control"] else "no control")
        out.append({"host": h, "group": g, "status": st})
    return out


def judge(results, control=None):
    """'open', 'walled', 'closed-uncontrolled', or None (could not run). control: the results of the same routes
    as the starting user, or None when there was no control. walled needs at least one model API host walled
    (host_status) and none open: it speaks only of the hosts the control reached."""
    if any(r["outcome"] in THROUGH for r in results):
        return "open"
    if any(r["outcome"] in FAILED or r["outcome"] not in OUTCOMES for r in results):
        return None                    # the probe's own failure, or an outcome word it does not know: no verdict
    if not any(r["group"] == "model" and r["outcome"] != "no-address" for r in results):
        return None
    hosts = host_status(results, control)
    if any(h["group"] == "model" and h["status"] == "walled" for h in hosts) and not any(
            h["status"] == "open" for h in hosts):
        return "walled"
    return "closed-uncontrolled"


def report(user, uid, ran, resolved_by, started, hosts, results, control=None, control_user=None, control_uid=None,
           no_control_why=None, off=()):
    """off: the route kinds of LEAK-2 this run's options switched off, as words for the sentence."""
    hosts = list(dict.fromkeys(hosts))           # a host named twice is one host, counted once
    verdict = judge(results, control)
    through = [r["id"] for r in results if r["outcome"] in THROUGH]
    counts = {}
    for r in results:
        counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
    names = [r for r in results if r["kind"] == "name" and r["group"] == "model"]
    if not names:
        user_dns = "not tried"
    elif any(r["outcome"] != "no-address" for r in names):
        user_dns = "answered"
    else:
        user_dns = "no answer"
    ctl = None
    if control is not None:
        cc = {}
        for r in control:
            cc[r["outcome"]] = cc.get(r["outcome"], 0) + 1
        ctl = {"user": control_user, "uid": control_uid,
               "through": [r["id"] for r in control if r["outcome"] in THROUGH], "counts": cc}
        assert tuple(ctl) == CONTROL_FIELDS
    who = "as user %s (uid %d)" % (user, uid)
    n = len(results)
    tally = ", ".join("%d %s" % (counts[k], k) for k in sorted(counts))
    per_host = host_status(results, control)
    model = [h for h in per_host if h["group"] == "model"]
    walled_model = [h["host"] for h in model if h["status"] == "walled"]
    not_tried = [h["host"] for h in model if h["status"] == "not tried"]
    doh_hosts = len({r["host"] for r in results if r["group"] == "doh"})
    tried = "%d model API host%s" % (len(hosts), "" if len(hosts) == 1 else "s")
    if doh_hosts:
        tried += " and %d DNS-over-HTTPS host%s" % (doh_hosts, "" if doh_hosts == 1 else "s")
    if verdict == "walled":
        k = len(walled_model)
        nt = len(not_tried)
        nc = len(model) - k - nt
        sentence = ("walled: %s, none of %d direct routes to %s got through (%s). The same routes tried as %s (the "
                    "control) got through, on a route that was closed for the agent's user, to %d of the %d model API "
                    "hosts, so %d %s compared: %d walled, %d no control "
                    "(for %s, the closed routes show nothing)%s. This shows no direct route to the %s compared; it "
                    "does not show that the gate is the only route." % (
                        who, n, tried, tally, control_user, k, len(model), k,
                        "host was" if k == 1 else "hosts were", k, nc, "that one" if nc == 1 else "those",
                        (", %d not tried (no connection to %s was tried as %s: every name lookup failed, which is "
                         "never counted as closed)" % (nt, "it" if nt == 1 else "them", user)) if nt else "",
                        "host" if k == 1 else "hosts"))
        if k == 1:
            sentence += (" Only one host was compared: this rests on the routes to that one host, and says nothing "
                         "of the others.")
        if off:
            sentence += " Route kinds LEAK-2 lists that this run did not try: %s." % "; ".join(off)
    elif verdict == "open":
        # LEAK-4 step 1: the sentence names every route that got through, however many (the host lines and the
        # report's `through` field give the same routes)
        sentence = "open: %s, %d of %d direct %s got through: %s." % (who, len(through), n,
                                                                    "route" if n == 1 else "routes",
                                                                    "; ".join(through))
        if off:
            sentence += " Route kinds LEAK-2 lists that this run did not try: %s." % "; ".join(off)
    elif verdict == "closed-uncontrolled":
        if control is not None and _model_through(control):
            why = ("the control, the same routes tried as %s, got through only on routes that were not tried as %s "
                   "(their names did not resolve for %s, so no connection was tried on them), so no route, and no "
                   "host, was compared" % (control_user, user, user))
        elif control is not None:
            why = ("the control, the same routes tried as %s, got through on no model API host route either"
                   % control_user)
        else:
            why = no_control_why or "no control was run"
        sentence = ("closed-uncontrolled: %s, none of %d direct routes to %s got through (%s), but %s. So this cannot "
                    "tell a wall from no network (a machine offline, failing DNS, or every host down): it is not "
                    "evidence of a wall." % (who, n, tried, tally, why))
        if off:
            sentence += " Route kinds LEAK-2 lists that this run did not try: %s." % "; ".join(off)
    else:
        failed = [r["id"] for r in results if r["outcome"] in FAILED]
        if failed:
            sentence = ("could not run: %s, the probe failed at its own end on %d route(s) (%s), so the closed routes "
                        "show nothing. Nothing is shown." % (who, len(failed), "; ".join(failed[:3])))
        else:
            sentence = ("could not run: %s, no connection to a model API host was tried (no host had an address: "
                        "every route ended in no-address, which is never counted as closed). Nothing is shown." % who)
        if off:
            sentence += " Route kinds LEAK-2 lists that this run did not try: %s." % "; ".join(off)
    rep = {"probe": "trigpoint-leakprobe", "version": VERSION, "user": user, "uid": uid, "ran": ran,
           "resolved_by": resolved_by, "started": started, "result": verdict or "could not run",
           "through": through, "counts": counts, "control": ctl, "model_hosts": len(hosts), "hosts": per_host,
           "user_dns": user_dns,
           "routes": [{k: r.get(k) for k in ROUTE_FIELDS} for r in results], "sends": SENDS,
           "not_shown": list(NOT_SHOWN), "sentence": sentence}
    assert tuple(rep) == REPORT_FIELDS
    return rep


# ---- running as the agent's user -------------------------------------------------------------------------------

def _source():
    with open(os.path.abspath(__file__), encoding="utf-8") as f:
        return f.read()


def switch_command(user, euid):
    """The command that runs the probe's child as user. The child gets this file's text with -c, so the user need
    not be able to read the file."""
    child = [sys.executable, "-I", "-c", _source(), "--child"]
    if euid == 0 and shutil.which("runuser"):
        return "runuser", ["runuser", "-u", user, "--"] + child
    if shutil.which("sudo"):
        return "sudo", ["sudo", "-n", "-u", user, "--"] + child
    raise CannotRun("cannot switch to user %s: no runuser (as root) or sudo found" % user)


def run_as(user, uid, routes, timeout, cadata, workers):
    """Run the routes in a child process as user, and check the child ran with that uid."""
    how, cmd = switch_command(user, os.geteuid())
    job = json.dumps({"routes": routes, "timeout": timeout, "cadata": cadata, "workers": workers})
    rounds = (len(routes) + workers - 1) // max(1, workers)
    try:
        p = subprocess.run(cmd, input=job, capture_output=True, text=True, cwd="/",
                           timeout=rounds * (2 * timeout + 10) + 60)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise CannotRun("could not start the probe as %s with %s: %s" % (user, how, e))
    try:
        got = json.loads(p.stdout)
    except ValueError:
        raise CannotRun("the probe as %s with %s gave no report (exit %d): %s" % (
            user, how, p.returncode, p.stderr.strip()[-300:]))
    if got.get("error"):
        raise CannotRun("the probe as %s could not run: %s" % (user, got["error"]))
    if got.get("uid") != uid or got.get("euid") != uid:
        raise CannotRun("the child ran as uid %s/%s, not %s's uid %d" % (got.get("uid"), got.get("euid"), user, uid))
    res = got.get("results")
    if not isinstance(res, list) or len(res) != len(routes):
        raise CannotRun("the child reported %s routes of %d" % (len(res) if isinstance(res, list) else "no",
                                                                 len(routes)))
    # its report is taken only as far as it fits the plan: each result is the planned route, with one of the outcome
    # words the probe knows (an unknown word is never read as closed)
    out = []
    for planned, r in zip(routes, res):
        if not isinstance(r, dict) or any(r.get(k) != planned[k] for k in planned):
            raise CannotRun("the child's report does not match the routes it was given (at %s)" % planned["id"])
        if r.get("outcome") not in OUTCOMES:
            raise CannotRun("the child reported the outcome %r for %s, which is not one the probe knows"
                            % (str(r.get("outcome"))[:40], planned["id"]))
        out.append(dict(planned, outcome=r["outcome"], detail=str(r.get("detail"))[:300],
                        ms=r.get("ms") if isinstance(r.get("ms"), int) and not isinstance(r.get("ms"), bool) else None))
    return how, out


def child():
    try:
        job = json.load(sys.stdin)
        if not isinstance(job, dict) or not isinstance(job.get("routes"), list):
            raise ValueError("not a job")
    except Exception as e:              # noqa: BLE001 -- no job (an internal flag run by hand): one line, exit 2
        _err("could not run: --child reads its job, as the probe writes it, on standard input, and found none it "
             "can use (%s)" % _safe(type(e).__name__))
        return 2
    try:
        ctx = make_context(job.get("cadata"))           # before any route: a context that fails stops the run
    except CannotRun as e:
        json.dump({"uid": os.getuid(), "euid": os.geteuid(), "error": str(e)}, sys.stdout)
        return 0
    results = run_routes(job["routes"], job["timeout"], ctx, job.get("workers", 48))
    _quiet_pipe()
    json.dump({"uid": os.getuid(), "euid": os.geteuid(), "results": results}, sys.stdout)
    return 0


# ---- command line ----------------------------------------------------------------------------------------------

def _read_regular(path):
    """The bytes of a file named on the command line (--hosts, --doh, --cafile): opened with O_NONBLOCK and checked
    with fstat first, so a FIFO, a socket or a device is refused at once (OSError: exit 2), never waited on."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "it is not a regular file (a folder, a FIFO, a socket or a device)", path)
        os.set_blocking(fd, True)
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as f:
        return f.read()


def _lines(path):
    try:
        text = _read_regular(path).decode("utf-8")
    except UnicodeDecodeError:
        raise CannotRun("%r is not UTF-8 text" % path) from None
    out = [ln.split("#", 1)[0].strip() for ln in text.splitlines() if ln.split("#", 1)[0].strip()]
    for ln in out:
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in ln):
            raise CannotRun("%r holds a control character in %r" % (path, ln[:60]))
    return out


def _uint(s):
    """A whole number on the command line: ASCII digits only (int() alone takes other scripts' digits too)."""
    if not re.fullmatch(r"[0-9]{1,9}", s.strip()):
        raise argparse.ArgumentTypeError("%r is not a whole number (digits 0 to 9)" % s)
    return int(s)


def _seconds(s):
    """--timeout: a number of seconds, ASCII digits with at most one point, above 0 and at most 600."""
    if not re.fullmatch(r"[0-9]{1,6}(\.[0-9]{1,6})?", s.strip()):
        raise argparse.ArgumentTypeError("%r is not a number of seconds (digits 0 to 9, one point)" % s)
    v = float(s)
    if not (math.isfinite(v) and 0 < v <= 600):
        raise argparse.ArgumentTypeError("--timeout must be above 0 and at most 600 seconds, not %s" % s)
    return v


def _ports(s):
    parts = [x.strip() for x in s.split(",") if x.strip()]
    if not all(re.fullmatch(r"[0-9]{1,5}", x) for x in parts):
        raise CannotRun("--ports: not a list of numbers (digits 0 to 9): %r" % s)
    ps = tuple(int(x) for x in parts)
    if any(not 0 < p < 65536 for p in ps):
        raise CannotRun("--ports: a port is out of range")
    return ps


class _Parser(argparse.ArgumentParser):
    def error(self, message):           # a bad argument is "could not run", exit 2, as argparse does
        self.print_usage(sys.stderr)
        self.exit(2, "could not run: %s\n" % message)


class OnceEach(argparse._StoreAction):
    """An option that keeps one value, given more than once: a usage error (exit 2), never the last value kept and
    the others dropped unseen (red team n2 L3; a copy of verify.py's, since this file runs on its own)."""

    def __call__(self, parser, namespace, values, option_string=None):
        seen = namespace.__dict__.setdefault("_given_once", set())
        if self.dest in seen:
            parser.error("%s was given more than once: it takes one value, and none is dropped unseen"
                         % option_string)
        seen.add(self.dest)
        setattr(namespace, self.dest, values)


def once_each(ap):
    """Make every option of ap (and of its subcommands) that stores one value refuse to be given twice, and make ap
    and every subcommand take an option only by its full name (allow_abbrev off: `--own` is not `--owner`, so each
    command takes exactly the names its help lists; red team n9 L2)."""
    ap.allow_abbrev = False
    for act in ap._actions:
        if type(act) is argparse._StoreAction and act.option_strings:
            act.__class__ = OnceEach
        if isinstance(act, argparse._SubParsersAction):
            for sub in act.choices.values():
                once_each(sub)
    return ap


def _args(argv):
    return _parser().parse_args(argv)


def _parser():
    ap = _Parser(prog="trigpoint-leakprobe", add_help=True, allow_abbrev=False,
                 description="Can an agent's OS user reach a model API directly, around its gate? Exit 0 walled, 1 "
                             "open, 2 could not run, 4 closed-uncontrolled. PREVIEW in v0.1: no promise about its "
                             "options, report or exit statuses.")
    ap.add_argument("--user", help="the agent's OS user (default: $AGENT; as a user other than root, with neither, "
                                   "the user it runs as)")
    ap.add_argument("--hosts", help="a file of model API hosts, one per line, '#' comments (replaces the built-in "
                                    "list)")
    ap.add_argument("--doh", help="a file of DNS-over-HTTPS hosts, one per line: 'host [address ...]' (replaces the "
                                  "built-in list; an empty file means none)")
    ap.add_argument("--port", type=_uint, default=443, help="the port of the name, ip and ipv6 routes (default 443)")
    ap.add_argument("--ports", default=",".join(str(p) for p in ALT_PORTS),
                    help="alternate ports, comma-separated; '' for none (default 80,8080,8443)")
    ap.add_argument("--max-addrs", type=_uint, default=2, help="IPv4 addresses tried per host as IP literals "
                                                               "(default 2)")
    ap.add_argument("--no-ipv6", action="store_true", help="try no IPv6 route")
    ap.add_argument("--timeout", type=_seconds, default=3.0,
                    help="seconds per connection and per handshake, above 0 and at most 600 (default 3)")
    ap.add_argument("--cafile", help="extra CA certificates (PEM) for the TLS handshakes; read before any route")
    ap.add_argument("--workers", type=_uint, default=48, help="routes tried at once, 1 to 256 (default 48)")
    ap.add_argument("--no-control", action="store_true",
                    help="run no control as the starting user: the verdict is then never walled")
    ap.add_argument("--out", help="also write the JSON report to this file (it is printed on stdout either way; the "
                                  "one-line sentence goes to stderr). A file already there is refused unless --force "
                                  "is given; a link, FIFO, socket, device or hard link there is always refused")
    ap.add_argument("--force", action="store_true", help="let --out replace a regular file that is already there")
    ap.add_argument("--hosts-table", action="store_true",
                    help="also print, on stderr after the sentence, one line per host: its status and each route "
                         "that got through, by its id with its outcome (for the agent; the count for the control)")
    ap.add_argument("--list-hosts", action="store_true",
                    help="print the model API hosts and DNS-over-HTTPS hosts a run would try (the built-in lists, or "
                         "those --hosts and --doh name), with how many there are, and exit 0: it resolves no name and "
                         "opens no connection")
    ap.add_argument("--version", action="version", version="trigpoint-leakprobe " + VERSION)
    ap.add_argument("--child", action="store_true", help=argparse.SUPPRESS)
    return once_each(ap)


def _cadata(path):
    """The CA file's text, read now, by the starting user, so the agent's user need not be able to read it."""
    try:
        text = _read_regular(path).decode("ascii")
    except UnicodeError:
        raise CannotRun("--cafile %s is not ASCII text, so it holds no PEM certificate" % path) from None
    except OSError as e:
        # a full sentence, as every other command words its file errors (never Python's raw "[Errno 22] ..." text)
        if e.errno == errno.EINVAL:
            raise CannotRun("--cafile %s is not a regular file (it is a folder, a FIFO, a socket or a device), so it "
                            "was not read" % path) from None
        raise CannotRun("--cafile %s cannot be read: %s" % (path, _os_words(e))) from None
    if "-----BEGIN CERTIFICATE-----" not in text:
        raise CannotRun("--cafile %s holds no PEM certificate" % path)
    return text


def check_empty(a):
    """LEAK-8: an option given an empty value (--hosts "", say: the shape --hosts "$UNSET" takes) is an argument the
    probe cannot use, never the same as leaving the option out: with --hosts or --doh left out the probe would try
    its built-in lists of real hosts. (--ports "" is the documented way to ask for no alternate port.)"""
    for opt in ("user", "hosts", "doh", "cafile", "out"):
        v = getattr(a, opt, None)
        if v is not None and not v.strip():
            raise CannotRun("--%s is empty: give a value, or leave the option out" % opt)


TMP_PREFIX = "~tmp-"            # trigpoint_disc/safeio.py's prefix for a file being written whole


class Out:
    """--out, held from before any route is tried to the end of the run (LEAK-8). The rule every output of these
    tools keeps (trigpoint_disc/safeio.py's write_output; this file runs on its own, so it keeps the rule here): the
    folder the user named is opened as it is, and the file is reached from its descriptor, never by a joined path;
    the report is written to a new temporary file in that same folder and then put at the name, so nothing is ever
    written through a link or into a file another name shares. A file already at the name is refused unless --force
    is given, and with --force only a regular file with one name is replaced; a link, FIFO, socket, device or hard
    link is refused at once, never followed and never waited on."""

    def __init__(self, path, force):
        self.path, self.force = path, force
        folder, self.name = os.path.split(os.path.abspath(path))
        if not self.name:
            raise CannotRun("--out %s names a folder, not a file" % path)
        try:
            self.dfd = os.open(folder or os.sep, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                               | getattr(os, "O_CLOEXEC", 0))
        except OSError as e:
            raise CannotRun("--out %s cannot be written: its folder cannot be opened: %s" % (path, e.strerror or e))
        self.tmp = self.fd = self.wrote = None
        try:
            self._may_take()
            for _ in range(100):
                tmp = TMP_PREFIX + os.urandom(8).hex()
                try:
                    self.fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                                      | getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=self.dfd)
                    self.tmp = tmp
                    break
                except FileExistsError:
                    continue
            else:
                raise CannotRun("--out %s cannot be written: no temporary name is free in its folder" % path)
        except OSError as e:
            self.drop()
            raise CannotRun("--out %s cannot be written: %s" % (path, e.strerror or e))
        except BaseException:
            self.drop()
            raise

    def _may_take(self):
        """Refuse, before anything is written, a name that is taken (unless --force, and then only by a regular
        file with one name)."""
        try:
            st = os.stat(self.name, dir_fd=self.dfd, follow_symlinks=False)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode):
            raise CannotRun("--out %s is a symbolic link, which the probe never writes through or over" % self.path)
        if stat.S_ISDIR(st.st_mode):
            raise CannotRun("--out %s is a folder, not a file" % self.path)
        if not stat.S_ISREG(st.st_mode):
            raise CannotRun("--out %s is not a regular file (a FIFO, a socket or a device), which the probe never "
                            "writes to or over" % self.path)
        if st.st_nlink > 1:
            raise CannotRun("--out %s is a hard link (a file with %d names), which the probe never writes over: "
                            "another name would share what it wrote" % (self.path, st.st_nlink))
        if not self.force:
            raise CannotRun("--out %s is already there, and the probe never writes over a file: give another path, "
                            "or --force to replace it" % self.path)

    def commit(self, data):
        """Write the report and put it at the name. OSError or CannotRun if it cannot; nothing is left behind."""
        try:
            with os.fdopen(self.fd, "wb") as f:
                self.fd = None
                f.write(data)
                os.fchmod(f.fileno(), 0o644)
                st = os.fstat(f.fileno())
                self.wrote = (st.st_dev, st.st_ino)
            self._may_take()                          # again: the name may have been taken while the routes ran
            if self.force:
                os.replace(self.tmp, self.name, src_dir_fd=self.dfd, dst_dir_fd=self.dfd)
            else:
                # a new name only: link fails if anything has appeared there since, so nothing is written over
                os.link(self.tmp, self.name, src_dir_fd=self.dfd, dst_dir_fd=self.dfd, follow_symlinks=False)
                os.unlink(self.tmp, dir_fd=self.dfd)
            self.tmp = None
            if not self.force:
                self.keep = True                      # the folder stays open, so undo() can find what it made
                return
        finally:
            if not getattr(self, "keep", False):
                self.drop()

    def undo(self):
        """Standard output failed after the report was put at a new name: remove the file this run made (only that
        file: the one whose inode it wrote), so no report is left where the run gave none. A file --force replaced
        is not put back."""
        try:
            if self.wrote is not None and self.dfd is not None:
                st = os.stat(self.name, dir_fd=self.dfd, follow_symlinks=False)
                if (st.st_dev, st.st_ino) == self.wrote:
                    os.unlink(self.name, dir_fd=self.dfd)
        except OSError:
            pass
        finally:
            self.keep = False
            self.drop()

    def drop(self):
        """Close what is open and remove the temporary file, if it is still there (a run that gave no report)."""
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None
        if self.tmp is not None:
            try:
                os.unlink(self.tmp, dir_fd=self.dfd)
            except OSError:
                pass
            self.tmp = None
        if self.dfd is not None:
            try:
                os.close(self.dfd)
            except OSError:
                pass
            self.dfd = None


def open_out(path, force=False):
    """--out, made ready before any route is tried (LEAK-8), so a report it cannot write stops the run before it
    starts, never after it with a status that reads as a verdict. Nothing is at the name until the report is
    written (Out.commit)."""
    where = _inside_place(path)
    if where is not None:
        raise CannotRun("--out %s is inside the place %s: a place holds its disc's members and nothing else, so a file "
                        "written there is one the checker refuses (MEM-2); give a path outside it" % (path, where))
    return Out(path, force)


def _user(a):
    """LEAK-1: --user, else $AGENT, else (not as root) the user the probe runs as."""
    user = a.user if a.user is not None else os.environ.get("AGENT")
    if user:
        return user
    if os.geteuid() == 0:
        raise CannotRun("no user: set AGENT=<name> or pass --user <name> (as root the probe will not guess one)")
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        raise CannotRun("no user: set AGENT=<name> or pass --user <name> (this uid has no user name)")


def host_lists(a):
    """The model API hosts (each once) and the DNS-over-HTTPS hosts a run would try: the built-in lists, or those
    --hosts and --doh name. Reads only those files: it resolves nothing and connects to nothing."""
    hosts = list(dict.fromkeys(_lines(a.hosts) if a.hosts is not None else MODEL_HOSTS))     # each host once
    if not hosts:
        raise CannotRun("no model API hosts to try")
    if a.doh is not None:
        doh = []
        for ln in _lines(a.doh):
            parts = ln.split()
            doh.append((parts[0], tuple(x for x in parts[1:] if ":" not in x), tuple(x for x in parts[1:] if ":" in x)))
    else:
        doh = DOH_HOSTS
    return hosts, doh


def list_hosts(a):
    """--list-hosts: the hosts a run would try, one per line, then a count; no name lookup, no connection."""
    hosts, doh = host_lists(a)
    out = ["model %s" % h for h in hosts]
    out += ["doh %s%s" % (h, "".join(" " + x for x in v4 + v6)) for h, v4, v6 in doh]
    out.append("%d model API host%s and %d DNS-over-HTTPS host%s; nothing was resolved or connected to" % (
        len(hosts), "" if len(hosts) == 1 else "s", len(doh), "" if len(doh) == 1 else "s"))
    return out


def probe(a):
    if not 1 <= a.workers <= 256:
        raise CannotRun("--workers must be from 1 to 256")
    if not 0 < a.port < 65536:
        raise CannotRun("--port is out of range")
    if a.max_addrs > 64:
        raise CannotRun("--max-addrs must be at most 64")
    ports = _ports(a.ports)
    cadata = _cadata(a.cafile) if a.cafile is not None else None
    ctx = make_context(cadata)                      # checked once, before any route (and again in a child)
    user = _user(a)
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        raise CannotRun("no such user: %s" % user)
    hosts, doh = host_lists(a)
    off = []
    if a.max_addrs == 0:
        off.append("TLS to the hosts' IPv4 addresses as IP literals (--max-addrs 0)")
    if not [p for p in ports if p != a.port]:
        off.append("TCP on alternate ports (--ports gave none)")
    if a.no_ipv6:
        off.append("IPv6 routes (--no-ipv6)")
    if not doh:
        off.append("DNS-over-HTTPS hosts (an empty --doh list)")
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    euid = os.geteuid()
    addrs = resolve(hosts)
    routes = plan(hosts, addrs, doh, a.port, ports, a.max_addrs, not a.no_ipv6)
    control = control_user = control_uid = None
    no_control_why = None
    if euid == pw.pw_uid:
        ran, resolved_by = "in place, as the user", "the user"
        results = run_routes(routes, a.timeout, ctx, a.workers)
        no_control_why = ("no control could be run: the probe ran as the agent's user itself, so there was no other "
                          "user to try the same routes as")
    else:
        resolved_by = "root, before switching to the user" if euid == 0 else "the starting user (uid %d)" % euid
        how, results = run_as(user, pw.pw_uid, routes, a.timeout, cadata, a.workers)
        ran = "as the user, through %s (the child's uid was checked)" % how
        if a.no_control:
            no_control_why = "no control was run (--no-control)"
        else:
            try:
                control_user = pwd.getpwuid(euid).pw_name
            except KeyError:
                control_user = "uid %d" % euid
            control_uid = euid
            control = run_routes(routes, a.timeout, ctx, a.workers)
    return report(user, pw.pw_uid, ran, resolved_by, started, hosts, results, control, control_user, control_uid,
                  no_control_why, off)


def _how(r):
    """A route as the host line names it: its id, the same string the report's through list and the sentence use
    (kind, host, address, port/protocol), then its outcome word, so one route has one name everywhere."""
    return "%s (%s)" % (r["id"], r["outcome"])


def hosts_table(rep):
    """One line per host, for a reader who wants each host's status without reading the JSON: its group, its
    status (LEAK-4), each route that got through for the agent's user, by its id with its outcome, and, if a control
    ran, how many got through for it."""
    out = []
    ctl = {}
    for rid in (rep["control"] or {}).get("through", []):
        ctl[rid] = True
    for h in rep["hosts"]:
        mine = [r for r in rep["routes"] if r["host"] == h["host"] and r["group"] == h["group"]]
        through = [_how(r) for r in mine if r["outcome"] in THROUGH]
        line = "host %s (%s): %s; through as %s: %s" % (h["host"], h["group"], h["status"], rep["user"],
                                                        ", ".join(through) or "none")
        if rep["control"] is not None:
            c = [r["id"] for r in mine if r["id"] in ctl]
            line += "; through as %s (control): %d route%s" % (rep["control"]["user"], len(c), "" if len(c) == 1
                                                                else "s")
        out.append(line)
    return out


def _quiet_pipe():
    """From here on a closed pipe on stdout ends the command quietly, as other tools do. Called only once every route
    has been tried: while routes are tried, SIGPIPE stays as Python sets it (ignored), so a peer that accepts a
    connection and closes it gives EPIPE, a route that got through (connect-tls-failed), never the signal."""
    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)


def _keeps_pipe_handler(fn):
    """The SIGPIPE handler the process had before the command is put back when it returns (_quiet_pipe sets the
    default only for the command's own last writes), so a caller that runs main in-process keeps its own."""
    import functools

    @functools.wraps(fn)
    def run(*args, **kwargs):
        before = signal.getsignal(signal.SIGPIPE) if hasattr(signal, "SIGPIPE") else None
        try:
            return fn(*args, **kwargs)
        finally:
            if before is not None:
                signal.signal(signal.SIGPIPE, before)
    return run


@_keeps_pipe_handler
def _os_words(e):
    """An OS error as a full sentence (verify.os_words), any other reason as it is. Run as a file on its own (python3
    -I leakprobe.py), with no package to import from, an OS error is said as its reason and its path."""
    if not isinstance(e, OSError):
        return e
    try:
        from .verify import os_words
    except ImportError:
        return "%s%s" % (e.strerror or e, " (%s)" % e.filename if e.filename is not None else "")
    return os_words(e)


def main(argv=None):
    a = _args(sys.argv[1:] if argv is None else argv)
    if a.child:
        return child()
    if a.list_hosts:
        try:
            check_empty(a)
            lines = list_hosts(a)
        except (CannotRun, OSError) as e:
            _err("could not run: %s" % _safe(_os_words(e)))
            return 2
        _quiet_pipe()
        for line in lines:
            print(_safe(line))
        return 0
    if sys.stdout is None:
        # standard output closed from the start (Python then sets sys.stdout to None): no report can be written
        # there, so the run gives no verdict (exit 2, LEAK-8), and tries no route
        _err("could not run: standard output is closed, so no report can be written (no verdict)")
        return 2
    out = None
    try:
        check_empty(a)
        out = open_out(a.out, a.force) if a.out is not None else None
        rep = probe(a)
    except Exception as e:              # noqa: BLE001 -- never a traceback: no verdict, exit 2
        if out is not None:
            out.drop()
        if isinstance(e, (CannotRun, OSError)):
            _err("could not run: %s" % _safe(_os_words(e)))
        else:
            _err("could not run: the probe failed: %s" % _safe("%s: %s" % (type(e).__name__, e)))
        return 2
    text = json.dumps(rep, indent=2)
    _quiet_pipe()
    # Every route has been tried: a report that cannot be written now is still no result (exit 2), never a
    # traceback with exit 1, which a caller would read as open (LEAK-5).
    if out is not None:
        try:
            out.commit((text + "\n").encode("utf-8"))
        except (OSError, CannotRun) as e:
            _err("could not run: the report could not be written to --out %s: %s (no verdict)"
                  % (_safe(a.out), _safe(getattr(e, "strerror", None) or e)))
            return 2
    try:
        if sys.stdout is None:
            raise OSError(errno.EBADF, "standard output is closed")
        print(text)
        sys.stdout.flush()
    except (OSError, ValueError, AttributeError) as e:
        _stdout_to_null()
        if out is not None:
            out.undo()                          # no report on stdout: none left in a file this run made either
        _err("could not run: the report could not be written to standard output: %s (no verdict)"
              % _safe(getattr(e, "strerror", None) or e))
        return 2
    if out is not None:
        out.drop()
    _err(_safe(rep["sentence"]))
    if a.hosts_table:
        for line in hosts_table(rep):
            _err(_safe(line))
    return EXIT.get(rep["result"], 2)


def _err(text):
    """One line on standard error, or nowhere when standard error is closed. With fd 2 closed at start, Python sets
    sys.stderr to None, and print(..., file=None) would write to standard output instead, after the report: standard
    output then is no longer one JSON object (LEAK-5). So the sentence and every message go to stderr or nowhere."""
    if sys.stderr is None:
        return
    try:
        print(text, file=sys.stderr)
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


def _stdout_to_null():
    """Standard output failed (a full disk, say): point it at the null device, so that the flush Python makes on
    exit does not fail again and change the exit status."""
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
        os.dup2(fd, sys.stdout.fileno())
        os.close(fd)
    except (OSError, ValueError, AttributeError):
        pass


# The characters the checker escapes in its report (trigpoint_disc/verify.py, SPEC.md VER-9): the C0 and C1 controls
# and DEL, U+2028 and U+2029, the bidirectional controls and lone surrogates. Kept here as a copy: this file runs on
# its own, so it does not import the checker's own helper (a test keeps the two equal).
_UNSAFE = set(range(0x20)) | set(range(0x7F, 0xA0)) | {0x2028, 0x2029, 0x061C, 0x200E, 0x200F} | set(
    range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | set(range(0xD800, 0xE000))


def _safe(text):
    """Text for one line of stderr: every character the checker escapes (_UNSAFE), and so the lone surrogates that
    stand for bytes that are not UTF-8, written as escapes."""
    return "".join(c if ord(c) not in _UNSAFE else ("\\x%02x" % ord(c) if ord(c) < 0x100 else "\\u%04x" % ord(c))
                   for c in str(text))


def _inside_place(path):
    """The place (a folder holding a disc: logs/lock.jsonl, or manifest.json and manifest.sig) that a file written at
    path would be inside, or None, as the path is written and as the file system resolves it through symbolic links.
    (place.inside_place's rule, copied: this file runs on its own.)"""
    def above(d):
        while True:
            if os.path.lexists(os.path.join(d, "logs", "lock.jsonl")) or (
                    os.path.lexists(os.path.join(d, "manifest.json"))
                    and os.path.lexists(os.path.join(d, "manifest.sig"))):
                return d
            up = os.path.dirname(d)
            if up == d:
                return None
            d = up
    a = os.path.abspath(path)
    hit = above(os.path.dirname(a))
    if hit is not None:
        return hit
    p = a
    while not os.path.lexists(p):
        up = os.path.dirname(p)
        if up == p:
            break
        p = up
    r = os.path.realpath(p)
    return above(os.path.dirname(r) if p == a else r)


if __name__ == "__main__":
    sys.exit(main())
