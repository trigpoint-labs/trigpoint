# SPDX-License-Identifier: Apache-2.0
"""The signed allowlist (DAEMON_SPEC D24, ALLOWLIST_DESIGN.md): the `net` cap, the address policy the egress proxy
applies, and the daemon's judgement of each connection the proxy asks about.

The `net` cap is a cap like `tools` (the disc's LOCK-1 leaves its meaning to the daemon):

    "net": {"hosts": {"api.telegram.org": {}, "node.chain.example:8545": {"up_bytes_day": 1000000},
                      "launch.example": {"ask": 1}},
            "limits": {"up_bytes_day": ..., "down_bytes_day": ..., "conns_per_min": ..., "open_max": ...,
                       "rows_per_min": ...}}

Each key of `hosts` is one host and one port (443 when none is written). The proxy (egress.py) asks the daemon about
each connection before a byte goes out or a name is looked up; the daemon answers with a lease of bytes and seconds,
counts what was used, and writes the rows: `net` (a connection, when it ends), `net-refused` (a refusal, the first
time), `net-count` (connections past rows_per_min in a minute, counted) and `refused-count` (repeats, counted)."""
import datetime as dt
import ipaddress
import json
import os
import re
import socket
import threading
import time

DEFAULT_PORT = 443
HOSTS_MAX = 256
ENTRY_FIELDS = ("up_bytes_day", "down_bytes_day", "conns_day", "ask")
LIMIT_DEFAULTS = {"up_bytes_day": 100_000_000, "down_bytes_day": 4_000_000_000, "conns_per_min": 300,
                  "open_max": 64, "rows_per_min": 60}
LEASE_UP = 1 << 20                 # bytes the proxy may send before it asks again
LEASE_DOWN = 16 << 20              # bytes it may take in before it asks again
LEASE_S = 30                       # seconds a lease lasts: a pause cuts an open connection within this
EXPIRE_S = 3 * LEASE_S + 60        # the backstop: a lease past its end this long with no word from the proxy
GONE_MAX = 512                     # connections closed by their lease's end, kept to tell a late close by
OPEN_ROW_S = 3600                  # a connection open longer has a row for each hour it stays open
PENDING_MAX = 4096                 # proposed lines kept for the page (round 6 review, L3)
OWNER_BODY_MAX = 300000            # the owner's API takes a body this large at most (server.py, jbody)
MODEL_API_WARNING = ("%s is a model's API: the agent would reach a model there around the door, so the door's spend "
                     "limits and its record wouldn't cover it")
CLOSED_KEPT = 1024                 # connection ids whose end is on the record, so a close told again isn't an orphan
BEYOND_MAX = 4096                  # hosts past the first 50 counted while the state can't be read (round 7, L2)
REFUSED_ROWS = 50                  # distinct refusals that are rows in a run (or a day with no run); past it, counted
TRIED_HALF_S = 1800                # a listed host's count of refusals lately halves every half hour (round 10, L1)
TRIED_NEW_PER_MIN = 10            # new hosts that may enter the refused-hosts list in a minute (round 11, L1, L2)
TRIED_SEEN_BYTES = 8192            # every host ever listed, a Bloom filter (65,536 bits), so a tick can say "never listed"
TRIED_SEEN_V = 2                   # a filter made by this code (round 14 review, L3): any other is made again
TRIED_GONE_MAX = 256               # the hosts last dropped from the list, named, so a tick can say one has gone
TRIED_MAX = 200                    # hosts refused as unlisted kept for the Limits page, the most recent (and every ticked)
ASK_WAIT_S = 600                   # as a tool's ask: ten minutes, then refused
WHOLE_MAX = 2 ** 53 - 1

# the hosts of model APIs: a model reached there goes round the door (its limits and its record), so a list naming
# one is warned of before it is signed and on every surface after, and the page and the record never offer one. Each
# name matches itself and every name under it (round 3 review, L5); the clouds' per-resource and per-region names
# match by their suffix. From the providers' own docs (20 Dec 2026): Amazon Bedrock's endpoints
# (bedrock-runtime.REGION.amazonaws.com, bedrock-mantle.REGION.api.aws, and the dual-stack api.aws forms), Azure
# OpenAI's and AI Foundry's resource hosts (RESOURCE.openai.azure.com, .cognitiveservices.azure.com,
# .services.ai.azure.com), Vertex AI's (aiplatform.googleapis.com, REGION-aiplatform.googleapis.com) and the Gemini
# API's (generativelanguage.googleapis.com).
MODEL_API_HOSTS = {"api.anthropic.com", "api.openai.com", "openrouter.ai", "generativelanguage.googleapis.com",
                   "aiplatform.googleapis.com", "api.mistral.ai", "api.x.ai", "api.deepseek.com", "api.groq.com",
                   "api.together.xyz", "api.cohere.com", "api.cohere.ai", "api.fireworks.ai",
                   "inference.nousresearch.com", "api.perplexity.ai", "api.moonshot.ai", "api.moonshot.cn",
                   "api.minimax.io", "router.huggingface.co", "api-inference.huggingface.co", "api.cerebras.ai",
                   "api.deepinfra.com", "openai.azure.com", "cognitiveservices.azure.com", "services.ai.azure.com",
                   # round 4 review, L3, and others checked against their docs (20 Dec 2026)
                   "models.github.ai", "models.inference.ai.azure.com", "integrate.api.nvidia.com",
                   "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com", "api.sambanova.ai", "api.hyperbolic.xyz",
                   "api.replicate.com", "api.ai21.com", "open.bigmodel.cn", "api.z.ai", "gateway.ai.cloudflare.com",
                   "api.siliconflow.cn", "api.siliconflow.com", "api.novita.ai", "api.voyageai.com",
                   "api.featherless.ai", "api.reka.ai"}
# a best effort: no list of model APIs can be complete, so the docs and the warnings say so
MODEL_API_FORMS = (re.compile(r"bedrock[a-z0-9-]*\.[a-z0-9-]+\.(amazonaws\.com|amazonaws\.com\.cn|api\.aws)"),
                   re.compile(r"[a-z0-9-]+-aiplatform\.googleapis\.com"))

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_HOSTCHARS = re.compile(r"[A-Za-z0-9.-]{1,253}\.?")

# the addresses no entry may name and no connection may reach, besides what ipaddress calls not global
_V4_REFUSED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4")]
_V6_REFUSED = [ipaddress.ip_network(n) for n in (
    "::/96", "::ffff:0:0:0/96", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8", "2001:db8::/32", "100::/64",
    "2001::/23", "3fff::/20",
    # IANA's special-purpose registry has these as not globally reachable, where Python's tables don't (round 8
    # review, L7): SRv6 segment ids (RFC 9602) and the dummy prefix (RFC 9780)
    "5f00::/16", "100:0:0:1::/64")]                     # ::/96 (IPv4-compatible, with :: and ::1 in it), ::ffff:0:0:0/96 (SIIT)
# the clouds' metadata and platform addresses that aren't in a private or link-local range: never public here
METADATA = {"168.63.129.16"}          # Azure's WireServer (and its DNS), on every Azure VM
# names only a private network resolves (RFC 6761 and 6762, and the suffixes networks keep for their own): never
# signed, never proposed
PRIVATE_SUFFIXES = ("internal", "local", "localhost", "localdomain", "lan", "home.arpa", "intranet", "corp", "home",
                    "private", "svc")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")


def _slice(room, cap):
    """A lease from what is left: at most cap, and a quarter of what is left (all of it under 1 KB), so connections
    at once share a host's day, and each asks again as it goes."""
    if room <= 0:
        return 0
    return min(cap, room if room <= 1024 else max(1024, room // 4))


class NetRefused(Exception):
    """A connection the daemon won't let out: .why is the short code on the row, .line what the agent is told."""

    def __init__(self, why, line):
        super().__init__(line)
        self.why, self.line = why, line


# ------------------------------------------------------------------ hosts and addresses
def ipv4_spelling(host):
    """The dotted form of an IPv4 address written any way the C library reads one (127.1, 0x7f.1, 2130706433), or
    None. A name that reads so is an address, never a name to look up."""
    if not re.fullmatch(r"[0-9a-fA-FxX.]{1,64}", host):
        return None
    try:
        return socket.inet_ntoa(socket.inet_aton(host))
    except OSError:
        pass
    try:
        return str(ipaddress.IPv4Address(host))
    except ValueError:
        return None


def normalise_host(host):
    """(kind, host) for a host as a client or the owner wrote it: kind "name", "v4" or "v6"; the host in its one
    form (a name in lower case with no trailing dot; an address dotted, or IPv6 compressed, without brackets).
    Raises ValueError for anything else."""
    if not isinstance(host, str) or not host:
        raise ValueError("no host")
    if host.startswith("[") and host.endswith("]"):
        try:
            a = ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            raise ValueError("not an IPv6 address") from None
        if a.scope_id:
            raise ValueError("an IPv6 address with a zone")
        return "v6", a.compressed
    if ":" in host:
        try:
            return "v6", ipaddress.IPv6Address(host).compressed
        except ValueError:
            raise ValueError("not a host") from None
    if not _HOSTCHARS.fullmatch(host):
        raise ValueError("a host is ASCII letters, digits, '-' and '.' (an international name in its xn-- form)")
    v4 = ipv4_spelling(host.rstrip("."))
    if v4 is not None:
        return "v4", v4
    h = host.lower()
    if h.endswith("."):
        h = h[:-1]
    labels = h.split(".")
    if len(h) > 253 or not all(_LABEL.fullmatch(x) for x in labels):
        raise ValueError("not a host name")
    if labels[-1].isdigit():
        raise ValueError("a name whose last label is all digits")
    return "name", h


def addr_refused(ip, own=()):
    """Why a connection may not go to this address (a short reason), or None for a public address."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "not an address"
    if a.version == 6:
        # an IPv6 form that carries an IPv4 address is refused outright, whatever the IPv4 inside (round 6 review,
        # L5): a signed host never needs one, and a gateway could carry it anywhere
        if a.ipv4_mapped is not None:
            return "an IPv4 address in an IPv6 form (mapped)"
        if a in _NAT64_LOCAL or a in _NAT64:
            return "an IPv4 address in an IPv6 form (NAT64)"
        if a.sixtofour is not None:
            return "an IPv4 address in an IPv6 form (6to4)"
        if a.teredo is not None:
            return "an IPv4 address in an IPv6 form (Teredo)"
        if any(a in n for n in _V6_REFUSED) or not a.is_global:
            return "a private, loopback, link-local or reserved address"
    else:
        if str(a) in METADATA:
            return "a cloud's metadata address"
        if any(a in n for n in _V4_REFUSED) or not a.is_global:
            return "a private, loopback, link-local, shared or reserved address"
    if str(a) in own:
        return "an address of this machine"
    return None


def private_name(name):
    """The private-use suffix a name ends in, or None."""
    for suf in PRIVATE_SUFFIXES:
        if name == suf or name.endswith("." + suf):
            return suf
    return None


def parse_key(key):
    """(host, port, kind) for one key of `hosts`, which must be written in its one form. Raises ValueError."""
    if not isinstance(key, str) or not key or len(key) > 270:
        raise ValueError("an entry is HOST or HOST:PORT")
    port = None
    if key.startswith("["):
        i = key.find("]")
        if i < 0:
            raise ValueError("an IPv6 address is written in brackets, [2001:db8::7]:443")
        host, rest = key[:i + 1], key[i + 1:]
        if rest:
            if not rest.startswith(":"):
                raise ValueError("an entry is HOST or HOST:PORT")
            port = rest[1:]
    elif ":" in key:
        host, _, port = key.rpartition(":")
    else:
        host = key
    if port is not None:
        if not re.fullmatch(r"[1-9][0-9]{0,4}", port) or not 1 <= int(port) <= 65535:
            raise ValueError("a port is 1 to 65535")
        port = int(port)
    if "*" in host:
        raise ValueError("wildcards can't be signed: name each host")
    kind, canon = normalise_host(host)
    written = "[%s]" % canon if kind == "v6" else canon
    if written != host:
        raise ValueError("write it as %s" % (written if port is None else "%s:%d" % (written, port)))
    if kind == "name":
        if "." not in canon or canon == "localhost" or canon.endswith(".localhost"):
            raise ValueError("a name of this machine, or with no dot, can't be signed")
        if private_name(canon):
            raise ValueError("a name only a private network resolves (.%s) can't be signed" % private_name(canon))
    else:
        why = addr_refused(canon)
        if why:
            raise ValueError("%s can't be signed" % why)
    return canon, port if port is not None else DEFAULT_PORT, kind


def key_of(host, port):
    h = "[%s]" % host if ":" in host else host
    return h if port == DEFAULT_PORT else "%s:%d" % (h, port)


def _whole(v, low=0):
    return isinstance(v, int) and not isinstance(v, bool) and low <= v <= WHOLE_MAX


def net_problem(net):
    """Why a `net` cap is not one the daemon reads as meant, or None. Names the entry."""
    if not isinstance(net, dict):
        return "net is a set of hosts and limits"
    for k in net:
        if k == "learn":
            return "net.learn: learn mode isn't in this version (find hosts with allowlist import --from-record)"
        if k not in ("hosts", "limits"):
            return "net.%s isn't part of the allowlist (hosts, limits)" % str(k)[:40]
    hosts = net.get("hosts", {})
    if not isinstance(hosts, dict):
        return "net.hosts is a set of entries"
    if len(hosts) > HOSTS_MAX:
        return "net.hosts holds at most %d entries" % HOSTS_MAX
    seen = {}
    for key, e in hosts.items():
        try:
            host, port, _ = parse_key(key)
        except ValueError as x:
            return "net.hosts entry %r: %s" % (str(key)[:80], x)
        if (host, port) in seen:
            return "net.hosts entries %r and %r name the same host and port" % (seen[(host, port)], key)
        seen[(host, port)] = key
        if not isinstance(e, dict):
            return "net.hosts entry %r is a set of fields ({} for none)" % key
        for f, v in e.items():
            if f == "http":
                return ("net.hosts entry %r: plain HTTP isn't carried in this version: an entry is reached over TLS "
                        "(https), through CONNECT" % key)
            if f not in ENTRY_FIELDS:
                return "net.hosts entry %r: %s isn't a field (%s)" % (key, str(f)[:40], ", ".join(ENTRY_FIELDS))
            if f == "ask":
                if v not in (0, 1) or isinstance(v, bool):
                    return "net.hosts entry %r: %s is 0 or 1" % (key, f)
            elif not _whole(v):
                return "net.hosts entry %r: %s is a whole number from 0 to 2^53-1" % (key, f)
    limits = net.get("limits", {})
    if not isinstance(limits, dict):
        return "net.limits is a set of limits"
    for f, v in limits.items():
        if f not in LIMIT_DEFAULTS:
            return "net.limits.%s isn't a limit (%s)" % (str(f)[:40], ", ".join(LIMIT_DEFAULTS))
        if not _whole(v):
            return "net.limits.%s is a whole number from 0 to 2^53-1" % f
    return None


def readable(net):
    """The list as the proxy's judge reads it: {"hosts": {(host, port): entry}, "limits": {...}}; None for no list,
    False for one that can't be read (every connection refused)."""
    if net is None:
        return None
    if net_problem(net) is not None:
        return False
    hosts = {}
    for key, e in (net.get("hosts") or {}).items():
        host, port, _ = parse_key(key)
        hosts[(host, port)] = dict(e)
    return {"hosts": hosts, "limits": dict(LIMIT_DEFAULTS, **(net.get("limits") or {})),
            "signed_limits": sorted((net.get("limits") or {}))}


def esc(text):
    """Text from a file (a file's name is the agent's text too) as the owner reads it, on a terminal or the page:
    anything outside printable ASCII made a visible escape (\\x1b, \\x0d, \\x0a, \\u2215, ...), so nothing an agent
    wrote can redraw, hide or add a line (round 4 review, L1), or pass for another path with a lookalike character,
    a division slash for a slash or a blank that isn't a space (round 5 review, L2)."""
    out = []
    for ch in str(text):
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")       # a backslash itself escaped, so no name can show as another's escape (round 6, L6)
        elif 0x20 <= o < 0x7f:
            out.append(ch)
        elif o < 0x100:
            out.append("\\x%02x" % o)
        elif o < 0x10000:
            out.append("\\u%04x" % o)
        else:
            out.append("\\U%08x" % o)
    return "".join(out)


CUT_MARK = "...#"                  # a label cut for length ends CUT_MARK and 12 hex digits of the whole's digest


def label(text, most=200):
    """esc(text), cut to `most` characters if longer, with a digest of the whole kept, so two long names never show as
    one label (round 6 review, L6). A name that isn't cut never looks like one that is (round 7 review, L3): any
    CUT_MARK in it, and a '#' before 12 hex digits at its end, show as \\x23 (esc never writes that for anything else,
    since a backslash shows as \\\\)."""
    e = esc(text)
    if len(e) <= most:
        e = e.replace(CUT_MARK, "...\\x23")
        if re.search(r"#[0-9a-f]{12}$", e):
            e = e[:-13] + "\\x23" + e[-12:]
        if len(e) <= most:
            return e
    import hashlib
    return e[:most - 16] + CUT_MARK + hashlib.sha256(str(text).encode("utf-8", "surrogatepass")).hexdigest()[:12]


def origin_id(text):
    """An origin's id, for the page's "tick all from" buttons (round 7 review, L3): 32 hex digits of the SHA-256 of
    its whole text, so lines group by the file itself, never by how its name is shown."""
    import hashlib
    return hashlib.sha256(str(text).encode("utf-8", "surrogatepass")).hexdigest()[:32]


def cut_raw(text, most=1024):
    """A source's or an origin's text as the command line sends it (round 7 review, L1): at most `most` characters,
    and when cut, a digest of the whole after CUT_MARK, so two long names stay two."""
    import hashlib
    text = str(text)
    if len(text) <= most:
        return text
    return text[:most - 16] + CUT_MARK + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:12]


def canon_key(key):
    """A list key in its one form (HOST for port 443, HOST:PORT otherwise), or None if it isn't a key."""
    try:
        host, port, _ = parse_key(key)
    except (ValueError, TypeError):
        return None
    return key_of(host, port)


def canonical(net):
    """The list with each key in its one form (round 4 review, L2: an entry written HOST:443 means HOST), for every
    surface the owner reads and every change made: the signed text is never rewritten. A list that can't be read is
    given back as it is."""
    if not isinstance(net, dict) or net_problem(net) is not None:
        return net
    out = dict(net)
    out["hosts"] = {canon_key(k): e for k, e in (net.get("hosts") or {}).items()}
    return out


def model_api(host):
    """A model's API: a name on the list or under one, or a cloud's per-region form."""
    if not isinstance(host, str):
        return False
    labels = host.split(".")
    if any(".".join(labels[i:]) in MODEL_API_HOSTS for i in range(len(labels))):
        return True
    return any(f.fullmatch(host) for f in MODEL_API_FORMS)


def warnings(net):
    """What every surface says of a list as signed (the daemon never changes it)."""
    out = []
    r = readable(net)
    if not r:
        return out
    for (h, p), e in sorted(r["hosts"].items()):
        if model_api(h):
            out.append("%s is a model's API: a model reached there goes round the door, so the door's spend limits "
                       "and its record don't cover it (the list of model APIs is a best effort, never complete)"
                       % key_of(h, p))
    return out


def proposable(host, port=DEFAULT_PORT):
    """None if host:port could be signed, else why it can't (this machine, a private address, a bad form)."""
    try:
        kind, h = normalise_host(host)
    except ValueError as x:
        return "not a host (%s)" % x
    if kind == "name":
        if h == "localhost" or h.endswith(".localhost"):
            return "a name of this machine"
        if "." not in h:
            return "a name with no dot (not a public name)"
        if private_name(h):
            return "a name only a private network resolves (.%s)" % private_name(h)
        return None
    why = addr_refused(h)
    if why:
        return "this machine" if h.startswith("127.") or h == "::1" else why
    return None


# ------------------------------------------------------------------ the judge
class NetGate:
    """The daemon's half of the allowlist: judges each connection the proxy asks about, gives leases, counts bytes
    and connections, and writes the rows. Its state (net.json in the daemon's state folder) holds the day's counts,
    the connections open, the refusals counted and the hosts tried."""

    def __init__(self, keeper, gate, state_path, clock=None):
        self.k, self.gate, self.path = keeper, gate, state_path
        self.clock = clock or gate.clock
        self.lock = threading.RLock()
        # no net.json at start: the first start, or counts starting again (core says which, round 7 review, N4)
        self.fresh = not os.path.exists(state_path)
        self.s, self.broken = self._read()
        self.bk = self._bk_new() if self.broken else None
        self._take(self.clock())
        self.ask_new = None              # set by the daemon: makes an ask, returns its id
        self.ask_state = None            # set by the daemon: (aid) -> the ask's record, or None

    def _read(self):
        """(the state, None), or ({}, why) when net.json is there and can't be read."""
        if not os.path.exists(self.path):
            return {}, None
        try:
            with open(self.path) as f:
                s = json.load(f)
            if not isinstance(s, dict):
                raise ValueError("not an object")
            return s, None
        except (OSError, ValueError) as e:
            # fails closed, as the limits gate's own state does (round 6 review, note 1): every connection is
            # refused and the file is left as it is (never written over, so no count starts again by itself)
            # until the owner mends it, moves it aside or resets it (allowlist reset-state)
            return {}, "the allowlist's state (%s) can't be read (%s)" % (os.path.basename(self.path),
                                                                         type(e).__name__)

    def _take(self, started):
        self._seen, self._seen_dirty = None, False       # read again from the state taken
        for k, v in (("used", {}), ("open", {}), ("tried", {}), ("counts", {})):
            if not isinstance(self.s.get(k), dict):
                self.s[k] = v
        # the daemon starts (round 5 review, M1): every connection still open on its record gets a fresh grace from
        # now, as if its lease had just been given, so the time the daemon was down, when the proxy couldn't give
        # word, never counts toward the backstop (_expire_leases: EXPIRE_S, 150 s, well over a lease and the proxy's
        # longest backoff, for its hello and its kept closes)
        for o in self.s["open"].values():
            if isinstance(o, dict):
                # the grace is given once (round 6 review, note 2): kept the first time the daemon starts after the
                # lease ended, and reused at every later start, so restarts can't hold the backstop off
                if o.get("until", o.get("t", started)) < started and "grace" not in o:
                    o["grace"] = started
                if "grace" in o:
                    o["until"] = max(o.get("until", o.get("t", started)), o["grace"])

    # ---------------------------------------------------------------- an unreadable state (round 7 review, L2)
    def _bk_new(self):
        return {"since": self._iso(), "refusals": 0, "rows": 0, "repeats": 0, "beyond": 0, "by_why": {},
                "hosts": {}, "hosts_beyond": 0, "hosts_beyond_more": False, "keys": set(), "beyond_set": set(),
                "held": set()}

    def _held(self, cid):
        """A connection the proxy still has while the state can't be read (its renewal or its close): counted, so a
        reset or a move says how many were open (round 8 review, L6)."""
        if self.bk is not None and isinstance(cid, str) and len(self.bk["held"]) < BEYOND_MAX:
            self.bk["held"].add(cid)

    def _broken_refusal(self, host, port, why, extra=0):
        """A refusal while the state can't be read: a row the first time for its host, port and reason (50 distinct
        at most), and every one counted, in memory, bounded: by reason, the first 50 hosts each, the hosts past them
        (to BEYOND_MAX), the repeats and the refusals past the 50 rows. The totals are one row when the state is
        back or the daemon stops."""
        n = 1 + extra
        with self.lock:
            if not self.broken or self.bk is None:
                # the state came back between the caller's look and now (round 8 review, L5): an ordinary refusal
                return self.refuse(host, port, why, extra=extra)
            b = self.bk
            b["refusals"] += n
            w = why if why in b["by_why"] or len(b["by_why"]) < 32 else "other"
            b["by_why"][w] = b["by_why"].get(w, 0) + n
            hp = key_of(host, port) if host else "-"
            key = "%s>%s" % (hp, why)
            if key in b["keys"]:
                b["repeats"] += n
            elif len(b["keys"]) < REFUSED_ROWS:
                b["keys"].add(key)
                b["rows"] += 1
                b["repeats"] += extra
                row = {"host": host or None, "port": port if host else None, "why": why}
                if extra:
                    row["count"] = n
                self.k.append_later("calls", "net-refused", row)
            else:
                b["beyond"] += n
            if hp in b["hosts"] or len(b["hosts"]) < REFUSED_ROWS:
                b["hosts"][hp] = b["hosts"].get(hp, 0) + n
            elif hp not in b["beyond_set"]:
                if len(b["beyond_set"]) < BEYOND_MAX:
                    b["beyond_set"].add(hp)
                    b["hosts_beyond"] += 1
                else:
                    b["hosts_beyond_more"] = True

    def unreadable(self):
        """While the state can't be read: what was refused since, for the page and status; else None."""
        with self.lock:
            if not self.broken:
                return None
            b = self.bk
            return {"why": self.broken, "since": b["since"], "refusals": b["refusals"], "rows": b["rows"],
                    "repeats": b["repeats"], "beyond": b["beyond"], "by_why": dict(b["by_why"]),
                    "hosts": dict(b["hosts"]), "hosts_beyond": b["hosts_beyond"],
                    "hosts_beyond_at_least": b["hosts_beyond_more"]}

    def unreadable_line(self):
        u = self.unreadable()
        if not u:
            return None
        n = lambda k, one: "%d %s%s" % (k, one, "" if k == 1 else "s")
        return ("%s: every connection is refused until you mend it, move it aside, or run trigpoint-daemon allowlist "
                "reset-state; since %s: %d refused (%s, %s, %d past the 50 rows; %s past the first 50%s)" % (
                    u["why"], u["since"], u["refusals"], n(u["rows"], "row"), n(u["repeats"], "repeat"), u["beyond"],
                    n(u["hosts_beyond"], "host"), ", at least" if u["hosts_beyond_at_least"] else ""))

    def _summary(self, ended):
        """The one row with the totals of a spell with the state unreadable."""
        u = self.unreadable()
        row = {k: u[k] for k in ("why", "since", "refusals", "rows", "repeats", "beyond", "by_why", "hosts",
                                 "hosts_beyond")}
        row["from"] = row.pop("since")
        row["to"] = self._iso()
        row["ended"] = ended
        if u["hosts_beyond_at_least"]:
            row["hosts_beyond_at_least"] = True
        self.k.append_later("calls", "net-unreadable", row)

    def restarted(self, why, held=None):
        """The day's counts start again from nothing: a row says so, and why (round 7 review, N4); after a time with
        the state unreadable, with the connections the proxy still had then (round 8 review, L6)."""
        row = {"why": why}
        if held is not None:
            row["open_at_reset"] = held
        self.k.append_later("calls", "net-counts-restarted", row)

    def _back(self, ended, restarted=None):
        """The state is back: the spell's totals, then (when the counts start from nothing) a row saying so, with how
        many connections the proxy still had (round 8 review, L6): their ends come as net-orphan-close rows."""
        self._summary(ended)
        held = len(self.bk["held"]) if self.bk else 0
        self.broken, self.bk = None, None
        if restarted:
            self.restarted(restarted, held)
        self._take(self.clock())
        self.save()

    def _look_again(self):
        """While the state can't be read, each tick looks at the file again: mended, it is taken up as it is (its
        counts go on); moved aside, the counts start again."""
        with self.lock:
            if not self.broken:
                return
            if not os.path.exists(self.path):
                self.s = {}
                self._back("moved aside", "%s was moved aside while it couldn't be read" % os.path.basename(self.path))
                return
            s, why = self._read()
            if why is None:
                self.s = s
                self._back("mended")

    def reset_state(self):
        """The owner's reset (allowlist reset-state), only while the state can't be read: the file is kept beside
        it, renamed, and the counts start again from nothing, with a row saying so."""
        with self.lock:
            if not self.broken:
                raise ValueError("the allowlist's state can be read: there is nothing to reset")
            kept = None
            if os.path.exists(self.path):
                kept = "%s.unreadable-%s" % (self.path, self._iso().replace(":", ""))
                os.replace(self.path, kept)
            self.s = {}
            self._back("reset by the owner", "the owner reset the allowlist's state%s" % (
                " (the unreadable file kept as %s)" % os.path.basename(kept) if kept else ""))
            return {"ok": True, "kept": os.path.basename(kept) if kept else None}

    def stopping(self):
        """The daemon stops: a spell with the state unreadable is one row, so its totals outlive the process."""
        with self.lock:
            if self.broken and self.bk:
                self._summary("the daemon stopped, the state still unreadable")
                self.bk = self._bk_new()

    # ---------------------------------------------------------------- state
    def save(self):
        if self.broken:
            return                   # the unreadable file is the owner's to see and mend: never written over
        if getattr(self, "_seen_dirty", False):
            import base64
            self.s["tried_seen"] = base64.b64encode(bytes(self._seen)).decode()
            self._seen_dirty = False
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.s, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def _iso(self, t=None):
        return dt.datetime.fromtimestamp(self.clock() if t is None else t, dt.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")

    def _day(self):
        return self.gate.day_period()

    def _period(self):
        rid = self.gate.open_run()
        return ("run:" + rid) if rid else self._day()

    def list(self):
        return readable(self.gate.caps().get("net"))

    def _roll(self):
        """A new day starts the day's counts again; a new run (or day with no run) writes the refusals counted in the
        last one; minutes past are written as their counts; a connection open an hour more is a row again."""
        if self.broken:
            return
        day = self._day()
        if self.s.get("day") != day:
            self.s["day"] = day
            self.s["used"] = {}
            self.s["total"] = {"up": 0, "down": 0}     # what an open connection moves from now counts on the new day
        self.s.setdefault("total", {"up": 0, "down": 0})
        per = self._period()
        rc = self.s.get("refused")
        if not isinstance(rc, dict) or rc.get("period") != per:
            self._flush_refused()
            self.s["refused"] = {"period": per, "keys": [], "counted": 0, "hosts": {}}
        m = int(self.clock() // 60)
        mm = self.s.get("minute")
        if not isinstance(mm, dict) or mm.get("m") != m:
            self._flush_counts(m)
            self.s["minute"] = {"m": m, "conns": 0, "rows": 0}
        now = self.clock()
        for cid, o in self.s["open"].items():
            # every connection open an hour is a row, its start a row or a count (rows_per_min thins out only the
            # rows of connections starting): from then on it is a row connection, its end a row too
            if now - o.get("row_at", o["t"]) >= OPEN_ROW_S:
                o["row_at"] = now
                o["row"] = True
                self.k.append_later("calls", "net", self._row(cid, o, still_open=True))

    def _flush_refused(self):
        rc = self.s.get("refused")
        if isinstance(rc, dict) and rc.get("counted"):
            d = {"period": rc.get("period"), "count": rc["counted"], "why": "net"}
            if rc.get("hosts"):
                d["hosts"] = rc["hosts"]
            self.k.append_later("calls", "refused-count", d)
        self.s.pop("refused", None)

    def _flush_counts(self, now_m):
        counts = self.s.get("counts") or {}
        for key in sorted(counts):
            m, _, hp = key.partition(" ")
            if int(m) < now_m:
                c = counts.pop(key)
                host, port = c["host"], c["port"]
                self.k.append_later("calls", "net-count", {"minute": self._iso(int(m) * 60), "host": host,
                                                           "port": port, "conns": c["conns"], "up": c["up"],
                                                           "down": c["down"], "first": c["first"],
                                                           "last": c["last"]})
        self.s["counts"] = counts

    def tick(self):
        if self.broken:
            self._look_again()
            if self.broken:
                return
        with self.lock:
            self._roll()
            self._expire_leases()
            self._prune_signed()
            self.save()

    # ---------------------------------------------------------------- refusals
    def refuse(self, host, port, why, line=None, ip=None, extra=0):
        """A refusal: a net-refused row the first time for this host, port and reason in the run (or the day), up to
        REFUSED_ROWS distinct; the rest counted, and the count written when the run (or day) ends. Hosts refused as
        unlisted (or on another port) are gathered for the owner's one item."""
        with self.lock:
            if self.broken:                          # looked at under the lock (round 8 review, L5)
                return self._broken_refusal(host, port, why, extra)
            self._roll()
            rc = self.s["refused"]
            hp = key_of(host, port) if host else "-"
            key = "%s>%s" % (hp, why)
            if host and why in ("not-listed", "port"):
                self._tried(hp, 1 + extra)
            if key in rc["keys"] or len(rc["keys"]) >= REFUSED_ROWS:
                rc["counted"] += 1 + extra
                if host and why in ("not-listed", "port"):
                    h = rc["hosts"].get(hp)
                    if h is not None or len(rc["hosts"]) < REFUSED_ROWS:
                        h = h or {"n": 0}
                        h["n"] += 1 + extra
                        h["last"] = self._iso()
                        rc["hosts"][hp] = h
            else:
                rc["keys"].append(key)
                row = {"host": host or None, "port": port, "why": why}
                if why == "lost":            # refusals the proxy couldn't keep while the daemon was unreachable
                    row["count"] = 1 + extra
                elif extra:
                    rc["counted"] += extra
                if ip:
                    row["ip"] = ip
                self.k.append_later("calls", "net-refused", row)
            self.save()
        return {"verdict": "refused", "why": why, "line": line or self._line(why, host, port)}

    @staticmethod
    def _line(why, host, port):
        hp = key_of(host, port) if host else "this connection"
        return {"not-listed": "refused: %s isn't on the agent's allowlist; the owner sees it on the Limits page, "
                              "unticked, and can add it with one signature" % hp,
                "port": "refused: %s is on the allowlist on another port only" % hp,
                "paused": "refused: the agent is paused: no connection goes out until the pause is lifted",
                "list-unreadable": "refused: the signed allowlist can't be read: no connection goes out until the "
                                   "owner signs one that can",
                "open-max": "refused: too many connections open at once (net.limits.open_max)",
                "rate": "refused: too many connections this minute (net.limits.conns_per_min)",
                "ask-no": "refused: the owner didn't allow this connection to %s" % hp,
                "bad-host": "refused: that isn't a host the proxy takes",
                "ech": "refused: the client hid the name it asked for (ECH): the proxy can't see where it goes",
                }.get(why, "refused: %s (%s)" % (hp, why))

    # ---------------------------------------------------------------- one connection
    def _host_used(self, hp):
        u = self.s["used"].get(hp)
        if not isinstance(u, dict):
            u = self.s["used"][hp] = {"up": 0, "down": 0, "conns": 0}
        return u

    def _reserved(self, hp=None, skip=None):
        up = down = 0
        for cid, o in self.s["open"].items():
            if cid == skip or (hp is not None and o["hp"] != hp):
                continue
            up += max(0, o["lease_up"] - o.get("up", 0))
            down += max(0, o["lease_down"] - o.get("down", 0))
        return up, down

    def _room(self, lst, hp, entry, skip=None):
        """(bytes up, bytes down, the limit that leaves none up, the one that leaves none down) for one connection."""
        lim = lst["limits"]
        u = self._host_used(hp)
        ru, rd = self._reserved(hp, skip)
        tu, td = self._reserved(None, skip)
        rooms_up = [("net.limits.up_bytes_day", lim["up_bytes_day"] - self.s["total"]["up"] - tu)]
        rooms_down = [("net.limits.down_bytes_day", lim["down_bytes_day"] - self.s["total"]["down"] - td)]
        if "up_bytes_day" in entry:
            rooms_up.append(("up_bytes_day of %s" % hp, entry["up_bytes_day"] - u["up"] - ru))
        if "down_bytes_day" in entry:
            rooms_down.append(("down_bytes_day of %s" % hp, entry["down_bytes_day"] - u["down"] - rd))
        nu, up = min(rooms_up, key=lambda x: x[1])
        nd, down = min(rooms_down, key=lambda x: x[1])
        return max(0, up), max(0, down), nu, nd

    def _judge(self, host, port):
        """The list's say on a connection: (list, entry) or NetRefused."""
        try:
            self.gate.sound()
        except Exception as e:
            raise NetRefused("unsound", getattr(e, "line", None) or "refused: the place isn't sound") from None
        lst = self.list()
        if lst is False:
            raise NetRefused("list-unreadable", self._line("list-unreadable", host, port))
        if self.k.latch()["paused"]:
            raise NetRefused("paused", self._line("paused", host, port))
        hosts = (lst or {}).get("hosts") or {}
        entry = hosts.get((host, port))
        if entry is None:
            if any(h == host for h, _ in hosts):
                raise NetRefused("port", self._line("port", host, port))
            raise NetRefused("not-listed", self._line("not-listed", host, port))
        return lst, entry

    def open(self, cid, host, port, kind, boot, ask=None):
        """The proxy asks before a connection goes out. {"verdict": "allowed", lease...}, {"verdict": "ask", "ask"},
        or {"verdict": "refused", "why", "line"}; refusals are rows (bounded)."""
        if not isinstance(cid, str) or not re.fullmatch(r"[0-9a-f]{8,32}", cid):
            raise ValueError("cid is 8 to 32 hex digits")
        if kind != "tls":
            raise ValueError("kind is tls: plain HTTP isn't carried in this version")
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            return self.refuse(None, None, "bad-host")
        with self.lock:
            if self.broken:                          # looked at under the lock (round 8 review, L5)
                return self._refuse_broken(host, port)
        try:
            hkind, host = normalise_host(host)
        except ValueError:
            return self.refuse(None, None, "bad-host")
        with self.lock:
            self._roll()
            hp = key_of(host, port)
            try:
                lst, entry = self._judge(host, port)
            except NetRefused as e:
                if e.why == "unsound":
                    return {"verdict": "refused", "why": e.why, "line": e.line}
                return self.refuse(host, port, e.why, e.line)
            lim = lst["limits"]
            if len(self.s["open"]) >= lim["open_max"]:
                return self.refuse(host, port, "open-max")
            if self.s["minute"]["conns"] >= lim["conns_per_min"]:
                return self.refuse(host, port, "rate")
            u = self._host_used(hp)
            if "conns_day" in entry and u["conns"] >= entry["conns_day"]:
                return self.refuse(host, port, "over", "refused: %s has had its %d connections today (conns_day)"
                                   % (hp, entry["conns_day"]))
            up, down, nu, nd = self._room(lst, hp, entry)
            if up <= 0 or down <= 0:
                return self.refuse(host, port, "over", "refused: %s: %s is used up for today" % (
                    hp, nu if up <= 0 else nd))
            asked = None
            if entry.get("ask"):
                a = self.ask_state(ask) if (ask and self.ask_state) else None
                if a is None:
                    if self.ask_new is None:
                        return self.refuse(host, port, "ask-no")
                    aid = self.ask_new(hp, "connect to %s (asks every time)" % hp)
                    return {"verdict": "ask", "ask": aid, "line": "waiting for the owner to allow a connection to %s"
                            % hp}
                if a.get("net") != hp or a.get("status") != "approved" or a.get("net_used"):
                    return self.refuse(host, port, "ask-no")
                a["net_used"] = cid
                a["status"] = "ran"                      # allowed once: this connection took it
                asked = ask
            now = self.clock()
            lease_up, lease_down = _slice(up, LEASE_UP), _slice(down, LEASE_DOWN)
            mm = self.s["minute"]
            mm["conns"] += 1
            row = mm["rows"] < lim["rows_per_min"]
            if row:
                mm["rows"] += 1
            u["conns"] += 1
            o = {"hp": hp, "host": host, "port": port, "kind": kind, "t": now, "start": self._iso(now), "m": mm["m"],
                 "boot": boot, "lease_up": lease_up, "lease_down": lease_down, "until": now + LEASE_S,
                 "up": 0, "down": 0, "row": row}
            run = self.gate.open_run()
            if run:
                o["run"] = run
            if asked:
                o["asked"] = asked
            self.s["open"][cid] = o
            self.save()
            return {"verdict": "allowed", "lease_up": lease_up, "lease_down": lease_down, "lease_s": LEASE_S}

    def _settle(self, o, up, down):
        """Bytes the proxy says the connection has moved so far (totals): what's new counts on the day."""
        up = max(int(up), o.get("up", 0)) if isinstance(up, int) and not isinstance(up, bool) else o.get("up", 0)
        down = max(int(down), o.get("down", 0)) if isinstance(down, int) and not isinstance(down, bool) \
            else o.get("down", 0)
        # never more than the leases given: a proxy that says more has its say cut to them
        up, down = min(up, o["lease_up"]), min(down, o["lease_down"])
        du, dd = up - o.get("up", 0), down - o.get("down", 0)
        o["up"], o["down"] = up, down
        u = self._host_used(o["hp"])
        u["up"] += du
        u["down"] += dd
        self.s["total"]["up"] += du
        self.s["total"]["down"] += dd

    def more(self, cid, up, down):
        """A lease running out: what was used, and the next lease (cumulative), or a refusal that cuts it."""
        with self.lock:
            if self.broken:
                self._held(cid)
                return {"verdict": "refused", "why": "state-unreadable", "line": "refused: %s" % self.broken}
        with self.lock:
            self._roll()
            o = self.s["open"].get(cid)
            if o is None:
                if cid in (self.s.get("gone") or {}):
                    return {"verdict": "refused", "why": "lease-ran-out",
                            "line": "refused: the connection's lease ran out with no word from the proxy"}
                return {"verdict": "refused", "why": "unknown", "line": "refused: no such connection open"}
            o.pop("grace", None)                 # the proxy gave word: the start-up grace is spent
            self._settle(o, up, down)
            try:
                lst, entry = self._judge(o["host"], o["port"])
            except NetRefused as e:
                self.save()
                return {"verdict": "refused", "why": e.why, "line": e.line}
            ru, rd, nu, nd = self._room(lst, o["hp"], entry, skip=cid)
            # this connection's own lease left is given back, and a new one given from what is left now
            o["lease_up"] = o["up"] + _slice(ru, LEASE_UP)
            o["lease_down"] = o["down"] + _slice(rd, LEASE_DOWN)
            o["until"] = self.clock() + LEASE_S
            self.save()
            out = {"verdict": "allowed", "lease_up": o["lease_up"], "lease_down": o["lease_down"],
                   "lease_s": LEASE_S}
            if ru <= 0:
                out["over_up"] = nu
            if rd <= 0:
                out["over_down"] = nd
            return out

    def _row(self, cid, o, ended=None, still_open=False):
        r = {"cid": cid, "host": o["host"], "port": o["port"], "ip": o.get("ip"), "kind": o["kind"],
             "start": o["start"], "up": o.get("up", 0), "down": o.get("down", 0)}
        if still_open:
            r["still_open"] = 1
        else:
            r["end"] = self._iso()
            r["ended"] = ended or "closed"
        for k in ("run", "asked"):
            if o.get(k):
                r[k] = o[k]
        if o.get("expired"):
            # the daemon heard nothing from the proxy for this connection past its lease: its whole lease counted
            r["lease_ran_out"] = 1
        return r

    def _refuse_broken(self, host, port):
        """Every connection refused while the state can't be read: a row the first time (state-unreadable), and
        every one counted (round 7 review, L2)."""
        try:
            _, h = normalise_host(host)
        except (ValueError, TypeError):
            h = None
        why = self.broken or "the allowlist's state couldn't be read"
        self._broken_refusal(h, port if h else None, "state-unreadable")
        return {"verdict": "refused", "why": "state-unreadable",
                "line": "refused: %s: every connection is refused until the owner mends it" % why}

    def close(self, cid, up, down, why, ip=None, measured=False, host=None, port=None):
        """A connection ended. why "refused: KIND" is one the proxy refused after the daemon let it start (an SNI
        that isn't the host, a private address, a name that didn't resolve): nothing went out, so it is a refusal,
        never a connection's row, and its row in the minute's budget is given back."""
        with self.lock:
            if self.broken:
                # the proxy keeps it and tells it again once the state is back (round 7 review, L2): never dropped
                self._held(cid)
                return {"ok": False, "retry": True, "why": "state-unreadable"}
        with self.lock:
            self._roll()
            o = self.s["open"].pop(cid, None)
            if o is None:
                return self._late_close(cid, up, down, why, measured, host, port, ip)
            if isinstance(ip, str) and len(ip) <= 64:
                o["ip"] = ip
            m = re.fullmatch(r"refused: ([a-z][a-z0-9-]{0,31})", why) if isinstance(why, str) else None
            if m:
                # its row slot goes back to its own minute only: an earlier minute's budget is spent
                if o.get("row") and o.get("m") == self.s["minute"].get("m") and self.s["minute"].get("rows"):
                    self.s["minute"]["rows"] -= 1
                self._closed(cid)
                self.save()
                self.refuse(o["host"], o["port"], m.group(1), ip=o.get("ip"))
                return {"ok": True}
            if isinstance(why, str) and why.startswith("error") and not measured:
                # a fault, and counts the proxy can't vouch for: the whole of the leases given counts (with measured
                # counts, round 6 review L1, what moved counts, as for any close)
                up, down = o["lease_up"], o["lease_down"]
            self._settle(o, up, down)
            self._end(cid, o, why)
            self.save()
            return {"ok": True}

    def _closed(self, cid):
        """A connection id whose end is on the record: a close told again for it is taken, and nothing written."""
        c = self.s.setdefault("closed", [])
        if not isinstance(c, list):
            c = self.s["closed"] = []
        c.append(cid)
        del c[:-CLOSED_KEPT]

    def _end(self, cid, o, why):
        self._closed(cid)
        why = why if isinstance(why, str) and re.fullmatch(r"[a-z][a-z0-9 :._\[\]-]{0,160}", why) else "closed"
        if o.get("row"):
            self.k.append_later("calls", "net", self._row(cid, o, ended=why))
        else:
            m = int(self.clock() // 60)
            key = "%d %s" % (m, o["hp"])
            c = self.s["counts"].get(key) or {"host": o["host"], "port": o["port"], "conns": 0, "up": 0, "down": 0,
                                              "first": o["start"], "last": o["start"]}
            c["conns"] += 1
            c["up"] += o.get("up", 0)
            c["down"] += o.get("down", 0)
            c["first"] = min(c["first"], o["start"])
            c["last"] = max(c["last"], o["start"])
            self.s["counts"][key] = c

    def ip(self, cid, ip):
        """The address the proxy connected to, for the row."""
        with self.lock:
            o = self.s["open"].get(cid)
            if o is not None and isinstance(ip, str) and len(ip) <= 64:
                o["ip"] = ip
                self.save()

    def hello(self, boot):
        """The proxy started (again): every connection of an earlier start is gone, its whole lease counted."""
        if self.broken:
            # the proxy keeps it and tells it again once the state is back (round 7 review, L2): never dropped
            return {"ok": False, "retry": True, "why": "state-unreadable"}
        with self.lock:
            self._roll()
            for cid in [c for c, o in self.s["open"].items() if o.get("boot") != boot]:
                o = self.s["open"].pop(cid)
                self._settle(o, o["lease_up"], o["lease_down"])
                self._end(cid, o, "cut: egress restarted")
            self.save()
            return {"ok": True}

    def _expire_leases(self):
        """A connection whose lease ran out long ago, with no word from the proxy (round 4 review, M1: the proxy keeps
        its closes and sends them when the daemon answers again; this is the backstop): it is closed here. Its whole
        lease is counted, its ending row says plainly that the lease ran out with no word from the proxy, its
        open_max slot is freed, and it has no more still_open rows. A close that comes after is a late close
        (_late_close), never a second ending."""
        now = self.clock()
        for cid in [c for c, o in self.s["open"].items() if now - o.get("until", o["t"]) > EXPIRE_S]:
            o = self.s["open"].pop(cid)
            o["expired"] = True
            o["row"] = True
            pre_up, pre_down = o.get("up", 0), o.get("down", 0)
            self._settle(o, o["lease_up"], o["lease_down"])
            self._end(cid, o, "cut: lease ran out with no word from the proxy")
            gone = self.s.setdefault("gone", {})
            # what the backstop charged, so a late close can refund it (never more)
            gone[cid] = {"host": o["host"], "port": o["port"], "hp": o["hp"], "start": o["start"], "t": now,
                         "day": self.s.get("day"), "pre_up": pre_up, "pre_down": pre_down, "up": o["up"],
                         "down": o["down"]}
            for old in sorted(gone, key=lambda k: gone[k]["t"])[:max(0, len(gone) - GONE_MAX)]:
                gone.pop(old)

    def _orphan_close(self, cid, up, down, why, measured, host, port, ip):
        """A close for a connection this state never knew (round 8 review, L6): one opened before the state was reset
        or moved aside, or before a start with no net.json. Its end is one net-orphan-close row with what the proxy
        measured, counted into today (its bytes; its start was counted in the state that is gone)."""
        if not (isinstance(cid, str) and re.fullmatch(r"[0-9a-f]{8,32}", cid)):
            return {"ok": False}
        try:
            h = normalise_host(host)[1] if host else None
        except (ValueError, TypeError):
            h = None
        p = port if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535 else None
        m = re.fullmatch(r"refused: ([a-z][a-z0-9-]{0,31})", why) if isinstance(why, str) else None
        self._closed(cid)
        if m:
            # refused after a yes the gone state gave: nothing went out, a refusal as any other
            self.save()
            self.refuse(h, p if h else None, m.group(1))
            return {"ok": True, "orphan": True}
        row = {"cid": cid, "host": h, "port": p if h else None, "orphan": 1, "end": self._iso(),
               "ended": why if isinstance(why, str) and re.fullmatch(r"[a-z][a-z0-9 :._\[\]-]{0,160}", why)
               else "closed"}
        if isinstance(ip, str) and len(ip) <= 64:
            row["ip"] = ip
        if _whole(up) and _whole(down) and measured:
            row["up"], row["down"] = up, down
            if h:
                u = self._host_used(key_of(h, p))
                u["up"] += up
                u["down"] += down
            t = self.s["total"]
            t["up"], t["down"] = t["up"] + up, t["down"] + down
        else:
            row["counts"] = "unknown"
        self.k.append_later("calls", "net-orphan-close", row)
        self.save()
        return {"ok": True, "orphan": True}

    def _late_close(self, cid, up, down, why, measured=False, host=None, port=None, ip=None):
        """A close for a connection the daemon closed already when its lease ran out: one net-late-close row on the
        same connection id, with what the proxy says moved and why it ended, and no second ending row. A refund only
        (round 5 review, M1): today's counts drop from the whole lease the backstop charged to what the proxy says
        moved, never below what it had said before, never raised, and only on the day it was charged; the row has the
        counted and the corrected figures."""
        self._roll()
        gone = self.s.get("gone") or {}
        g = gone.pop(cid, None) if isinstance(cid, str) else None
        if g is None:
            if cid in (self.s.get("closed") or []):
                return {"ok": True, "repeat": True}     # its end is on the record already: nothing written again
            return self._orphan_close(cid, up, down, why, measured, host, port, ip)
        self._closed(cid)
        row = {"cid": cid, "host": g["host"], "port": g["port"], "start": g["start"], "late": 1, "end": self._iso()}
        m = re.fullmatch(r"refused: ([a-z][a-z0-9-]{0,31})", why) if isinstance(why, str) else None
        if m:
            # a refusal after the daemon's yes (round 6 review, L2): nothing went out, so it is a refusal, as on time
            # (a net-refused row the refusal counts and --from-record see), and its lease is refunded to nothing
            up = down = 0
            measured = True
            row["refused"] = m.group(1)
        if not measured:
            # counts the proxy can't vouch for (round 6 review, L1): said, and nothing refunded
            row["counts"] = "unknown"
        if _whole(up) and _whole(down):
            row["up"], row["down"] = up, down
            if "up" in g and measured:
                row["counted_up"], row["counted_down"] = g["up"], g["down"]
                drop_up = g["up"] - max(min(up, g["up"]), g["pre_up"])
                drop_down = g["down"] - max(min(down, g["down"]), g["pre_down"])
                if g.get("day") == self.s.get("day") and (drop_up or drop_down):
                    u = self._host_used(g["hp"])
                    drop_up, drop_down = min(drop_up, u["up"]), min(drop_down, u["down"])
                    u["up"] -= drop_up
                    u["down"] -= drop_down
                    t = self.s["total"]
                    t["up"], t["down"] = max(0, t["up"] - drop_up), max(0, t["down"] - drop_down)
                    row["refunded_up"], row["refunded_down"] = drop_up, drop_down
                row["corrected_up"] = g["up"] - row.get("refunded_up", 0)
                row["corrected_down"] = g["down"] - row.get("refunded_down", 0)
        row["ended"] = why if isinstance(why, str) and re.fullmatch(r"[a-z][a-z0-9 :._\[\]-]{0,160}", why) \
            else "closed"
        self.k.append_later("calls", "net-late-close", row)
        if m:
            self.refuse(g["host"], g["port"], m.group(1))
        self.save()
        return {"ok": True, "late": True}

    def refused_batch(self, items):
        """The proxy's own refusals (a caller that isn't the agent, an SNI that isn't the host, a private address,
        a malformed request...), a kind and the host each. 64 at most a batch; the rest counted."""
        if not isinstance(items, list):
            raise ValueError("items is a list")
        n = 0
        for it in items[:64]:
            if not isinstance(it, dict):
                continue
            why = it.get("why")
            if not isinstance(why, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", why):
                why = "other"
            host, port = it.get("host"), it.get("port")
            try:
                _, host = normalise_host(host) if host else (None, None)
            except ValueError:
                host = None
            if not (isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535):
                port = None if host is None else DEFAULT_PORT
            ip = it.get("ip") if isinstance(it.get("ip"), str) and len(it.get("ip")) <= 64 else None
            extra = it.get("count", 1)
            extra = extra - 1 if isinstance(extra, int) and not isinstance(extra, bool) and 1 <= extra <= 10 ** 6 \
                else 0
            self.refuse(host, port if host else None, why, ip=ip, extra=extra)
            n += 1
        lost = len(items) - 64 if len(items) > 64 else 0
        if lost and self.broken:
            self._broken_refusal(None, None, "lost", lost - 1)
        elif lost:
            with self.lock:
                self._roll()
                self.s["refused"]["counted"] += lost
                self.save()
        return {"ok": True, "taken": n}

    # ---------------------------------------------------------------- what the owner sees
    def _score(self, t, now):
        """A line's refusals lately: its count of refusals, halved every TRIED_HALF_S (round 10 review, L1)."""
        try:
            return float(t.get("score", 0)) * 0.5 ** (max(0.0, now - float(t.get("at", now))) / TRIED_HALF_S)
        except (TypeError, ValueError):
            return 0.0

    def _tried(self, hp, n):
        """A host refused as unlisted (or on another port), kept for the Limits page (the owner's decision of 20 Dec):
        its count, first and last, and its refusals lately (a count halved every half hour). TRIED_MAX kept: when
        full, a new host takes the place of the unticked line refused least lately, the one refused longest ago among
        equals (round 10 review, L1), never of one the owner ticked (pinned). At most TRIED_NEW_PER_MIN new hosts
        enter a minute. An agent can keep a host off this list, or push one off it, by naming its own hosts; any host
        can be typed, and ticked lines are never pushed out (round 14 review, L5). The hosts dropped are counted, and
        the last TRIED_GONE_MAX of them named, so a tick can say whether one was ever listed."""
        tried = self.s["tried"]
        now = self.clock()
        t = tried.get(hp)
        if t is None:
            self._seen_bits()                            # the filter made (and seeded) before any line goes (round 14)
            # at most TRIED_NEW_PER_MIN new hosts a minute enter the list (round 11 review, L1, L2): past that a new
            # host is only counted, so an agent can turn the list over no faster than that
            m = int(now // 60)
            a = self.s.get("tried_admit")
            if not isinstance(a, dict) or a.get("m") != m:
                a = self.s["tried_admit"] = {"m": m, "n": 0, "left": 0}
            if a["n"] >= TRIED_NEW_PER_MIN:
                a["left"] += 1
                self.s["tried_more"] = self.s.get("tried_more", 0) + 1
                return
            if len(tried) >= TRIED_MAX:
                pinned = set(self.pinned())
                old = [(self._score(x, now), x.get("last") or "", k) for k, x in tried.items() if k not in pinned]
                if not old:
                    self.s["tried_more"] = self.s.get("tried_more", 0) + 1
                    return
                gone = min(old)[2]
                tried.pop(gone)
                g = self.s.get("tried_gone")
                g = g if isinstance(g, list) else []
                g = [x for x in g if x != gone] + [gone]
                self.s["tried_gone"] = g[-TRIED_GONE_MAX:]
                self.s["tried_more"] = self.s.get("tried_more", 0) + 1
            t = tried[hp] = {"count": 0, "first": self._iso()}
            a["n"] += 1
            self._seen_add(hp)
        t["score"] = round(self._score(t, now) + n, 6)
        t["at"] = now
        t["count"] += n
        t["last"] = self._iso()

    def _seen_bits(self):
        """Every host ever listed, as a Bloom filter (TRIED_SEEN_BYTES, 4 hashes): a host not in it was never
        listed; one in it may have been."""
        import base64
        b = getattr(self, "_seen", None)
        if b is None:
            try:
                b = bytearray(base64.b64decode(self.s.get("tried_seen") or ""))
            except (ValueError, TypeError):
                b = bytearray()
            if len(b) != TRIED_SEEN_BYTES or self.s.get("tried_seen_v") != TRIED_SEEN_V or \
                    not isinstance(self.s.get("tried_seen_since"), str):
                # the filter starts now (round 11 review, L3), for a new state, a reset, a state moved aside, one
                # from before the filter, and one whose filter earlier code made (round 14 review, L3: rounds 10 to
                # 13 didn't all put in the hosts already listed, and none marked it), with every host listed now in
                # it (round 12, L3), so "was not on the list since" this time is never said of a host listed then
                if len(b) != TRIED_SEEN_BYTES:
                    b = bytearray(TRIED_SEEN_BYTES)
                tried = self.s.get("tried")
                for hp in (tried if isinstance(tried, dict) else {}):
                    if isinstance(hp, str):
                        for p in self._seen_pos(hp):
                            b[p >> 3] |= 1 << (p & 7)
                self.s["tried_seen_since"] = self._iso()
                self.s["tried_seen_v"] = TRIED_SEEN_V
                self._seen_dirty = True
            self._seen = b
        return b

    @staticmethod
    def _seen_pos(hp):
        import hashlib
        d = hashlib.sha256(hp.encode("utf-8", "surrogatepass")).digest()
        return [int.from_bytes(d[4 * i:4 * i + 4], "big") % (TRIED_SEEN_BYTES * 8) for i in range(4)]

    def _seen_add(self, hp):
        b = self._seen_bits()
        for p in self._seen_pos(hp):
            b[p >> 3] |= 1 << (p & 7)
        self._seen_dirty = True

    def was_listed(self, hp):
        """Whether a host off the list was on it: ("gone", None) (one of the last TRIED_GONE_MAX dropped), ("since",
        TIME) (not listed since the filter started, at TIME), or ("maybe", None) (listed long ago, or a host the
        filter can't tell apart: more often so once many hosts have been listed)."""
        if hp in (self.s.get("tried_gone") or []):
            return "gone", None
        b = self._seen_bits()
        since = self.s.get("tried_seen_since")
        if not isinstance(since, str) or all(b[p >> 3] & (1 << (p & 7)) for p in self._seen_pos(hp)):
            return "maybe", None                         # never "since None" (round 12 review, L4)
        return "since", since

    def tried_left_this_minute(self):
        a = self.s.get("tried_admit")
        return a.get("left", 0) if isinstance(a, dict) and a.get("m") == int(self.clock() // 60) else 0

    def pinned(self):
        """The lines the owner ticked (set by the daemon): never dropped from the kept hosts."""
        return ()

    def _signed_keys(self):
        lst = self.list() or {}
        return {key_of(h, p) for h, p in (lst.get("hosts") or {})} if lst else set()

    def _prune_signed(self):
        """A host signed leaves the kept hosts: removed and refused again later, it comes back, counted from then."""
        signed = self._signed_keys()
        gone = [hp for hp in self.s["tried"] if hp in signed]
        if gone:
            self._seen_bits()                            # the filter made (and seeded) before any line goes (round 14)
        for hp in gone:
            self.s["tried"].pop(hp)
        return bool(gone)

    def tried(self):
        """The hosts tried and refused as unlisted that aren't on the list now, the most recent first: each with its
        count, first and last, whether it can be signed (and why not), and a model API's warning."""
        with self.lock:
            if self._prune_signed() and not self.broken:
                self.save()
            items = []
            for hp, t in sorted(self.s["tried"].items(), key=lambda x: (x[1].get("last") or "", x[0]), reverse=True):
                item = {"host": hp, "count": t.get("count", 0), "first": t.get("first"), "last": t.get("last")}
                try:
                    host, port, _ = _split_hp(hp)
                    why = proposable(host, port)
                except ValueError:
                    host, why = None, "not a host"
                if why:
                    item["cant"] = why
                elif host and model_api(host.strip("[]")):
                    # never offered for a tick (round 2 review, L1), shown with its warning: the owner may type it
                    item["warning"] = MODEL_API_WARNING % hp
                    item["not_offered"] = ("a model's API: the agent reaches its model through the door; to sign it "
                                           "anyway, type it under the list, and its warning is shown first")
                items.append(item)
            return {"hosts": items, "more": self.s.get("tried_more", 0),
                    "left_this_minute": self.tried_left_this_minute(), "new_per_min": TRIED_NEW_PER_MIN}

    def tried_clear(self):
        """Forget the kept hosts, but for the ones the owner ticked; they stay on the record."""
        with self.lock:
            pinned = set(self.pinned())
            self._seen_bits()                            # the filter made (and seeded) before any line goes (round 14)
            self.s["tried"] = {k: v for k, v in self.s["tried"].items() if k in pinned}
            self.s["tried_more"] = 0
            self.save()

    def today(self):
        with self.lock:
            self._roll()
            return {"used": dict(self.s["used"]), "total": dict(self.s.get("total") or {"up": 0, "down": 0}),
                    "open": len(self.s["open"]),
                    "day": self.s.get("day")}

    def counted_now(self):
        """Refusals counted in the run (or day) still open, by host: not on the record yet."""
        with self.lock:
            rc = self.s.get("refused") or {}
            return dict(rc.get("hosts") or {})


def record_hosts(rows, counted=None, signed=()):
    """From the calls log's rows (and the refusals counted and not yet written): the hosts refused, each with how many
    times and when last, split into those that could be proposed and those left out with why. rows: the calls log's
    rows (dicts with type, time, data)."""
    found = {}

    def note(hp, why, n, last, host, port):
        f = found.setdefault(hp, {"host": host, "port": port, "count": 0, "last": "", "whys": set()})
        f["count"] += n
        f["last"] = max(f["last"], last or "")
        f["whys"].add(why)

    for r in rows:
        d = r.get("data") if isinstance(r, dict) else None
        if not isinstance(d, dict):
            continue
        if r.get("type") == "net-refused" and d.get("host"):
            port = d.get("port") if isinstance(d.get("port"), int) else DEFAULT_PORT
            note(key_of(d["host"], port), d.get("why"), 1, r.get("time"), d["host"], port)
        elif r.get("type") == "refused-count" and d.get("why") == "net" and isinstance(d.get("hosts"), dict):
            for hp, h in d["hosts"].items():
                if isinstance(h, dict) and isinstance(h.get("n"), int):
                    try:
                        host, port, _ = _split_hp(hp)
                    except ValueError:
                        continue
                    note(hp, "not-listed", h["n"], h.get("last"), host, port)
    for hp, h in (counted or {}).items():
        try:
            host, port, _ = _split_hp(hp)
        except ValueError:
            continue
        note(hp, "not-listed", h.get("n", 0), h.get("last"), host, port)
    add, left = [], []
    for hp, f in sorted(found.items()):
        why = proposable(f["host"], f["port"])
        if why is None and model_api(f["host"]):
            why = "the model's API: the agent reaches its model through the door"
        if why is None and "private-address" in f["whys"]:
            why = "its name resolved to a private or loopback address"
        if why is None and not (f["whys"] & {"not-listed", "port"}):
            why = "refused for another reason (%s)" % ", ".join(sorted(str(w) for w in f["whys"]))
        item = {"host": hp, "count": f["count"], "last": f["last"]}
        if why is None and hp in signed:
            why = "signed already"
        if why is None:
            add.append(item)
        else:
            left.append(dict(item, why=why))
    return add, left


def _split_hp(hp):
    if hp.startswith("["):
        i = hp.index("]")
        host, rest = hp[1:i], hp[i + 1:]
        port = int(rest[1:]) if rest.startswith(":") else DEFAULT_PORT
        return host, port, "v6"
    host, _, port = hp.partition(":")
    return host, int(port) if port else DEFAULT_PORT, None
