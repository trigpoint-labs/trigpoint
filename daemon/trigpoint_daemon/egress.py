# SPDX-License-Identifier: Apache-2.0
"""trigpoint-egress: the egress proxy of the signed allowlist (DAEMON_SPEC D24, ALLOWLIST_DESIGN.md section 2).

It runs as its own OS user (never the agent's), on 127.0.0.1:788 on a box, and is the agent's only way to an outside
host. For each connection the agent asks for, it:

1. takes the agent's user only (the wall's mark on its packets, or its uid on the loopback in tests);
2. reads the request, CONNECT host:port, within 10 seconds and 16 KB (plain HTTP isn't carried: any other request
   is refused, and is a row);
3. asks the daemon (egress/open, with egress.token) before anything is looked up or sent: an unsigned name is never
   resolved;
4. for TLS, reads the ClientHello and checks its one SNI name is the host asked for;
5. resolves the name itself and refuses it if any address is private, loopback, link-local, shared, metadata or this
   machine's own; connects to the address it checked, never looking the name up again;
6. relays bytes, within leases of bytes and seconds the daemon gives and renews (egress/more): a pause, a limit
   reached or the daemon unreachable cuts the connection within the lease;
7. tells the daemon how it ended (egress/close), and its own refusals (egress/refused).

It never decrypts TLS. Standard library only."""
import argparse
import collections
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import select
import socket
import struct
import sys
import threading
import time

from . import net as N

HEAD_MAX = 16 * 1024
HELLO_MAX = 64 * 1024              # the most read for a ClientHello, its records' headers included
RECORDS_MAX = HELLO_MAX
RECORDS_CAP = 64                   # records in one ClientHello, at most (round 6 review, L4)
HEAD_S = 10
CONNECT_S = 10
IDLE_S = 900
CHUNK = 64 * 1024
WAIT_MAX = 16              # connections that haven't asked yet; the oldest is closed for a new one
CONNS_MAX = 256            # connections at once, all told (the daemon's open_max is lower)
SO_MARK = 36
REFUSALS_KEPT = 256        # distinct refusals kept while the daemon can't be told
# encrypted_client_hello (0xfe0d) and the older draft ESNI (0xffce): with either, the outer SNI the proxy
# checks is a cover name, and the server (a CDN) routes by a name it can't read (round 4 review, M2)
HIDDEN_NAME_EXTENSIONS = (0xfe0d, 0xffce)
DRAIN_S = 2.0              # stopping: at most this long telling the daemon the open connections' closes
CLOSES_KEPT = 1024         # connections' closes kept while the daemon can't be told (past it, the daemon's backstop:
                           # it closes a connection whose lease ran out with no word)
TELL_BACKOFF_MAX = 8.0     # seconds between tries while the daemon doesn't answer
ASK_POLL_S = 2.0
OWN_EVERY_S = 60


class Down(Exception):
    """The daemon can't be asked, or what answered isn't the daemon: nothing goes out."""


class Refuse(Exception):
    def __init__(self, why, line=None, host=None, port=None, ip=None, status=403):
        super().__init__(why)
        self.why, self.line, self.host, self.port, self.ip, self.status = why, line, host, port, ip, status


# ------------------------------------------------------------------ the daemon
class Link:
    """The proxy's line to the daemon, on the agent's port, with egress.token: the token never travels (an HMAC of a
    fresh nonce, the path and the body), and the answer carries the daemon's HMAC of the nonce and the answer."""

    def __init__(self, port, token, host="127.0.0.1", timeout=15):
        self.port, self.token, self.host, self.timeout = int(port), token, host, timeout

    def post(self, path, body, timeout=None):
        data = json.dumps(body).encode()
        nonce = "%010d" % int(time.time()) + os.urandom(11).hex()
        mac = hmac.new(self.token.encode(), b"egress-ask\n%s\n%s\n" % (nonce.encode(), path.encode()) + data,
                       hashlib.sha256).hexdigest()
        hdrs = {"Host": "127.0.0.1:%d" % self.port, "Content-Type": "application/json", "X-TP-Kind": "egress",
                "X-TP-Nonce": nonce, "X-TP-Mac": mac}
        try:
            c = http.client.HTTPConnection(self.host, self.port, timeout=timeout or self.timeout)
            c.request("POST", "/api/" + path, body=data, headers=hdrs)
            r = c.getresponse()
            raw = r.read(1 << 20)
            c.close()
        except (OSError, http.client.HTTPException) as e:
            raise Down("the daemon can't be asked (%s)" % type(e).__name__) from None
        want = hmac.new(self.token.encode(), b"answer\n%s\n" % nonce.encode() + raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, r.getheader("X-TP-Answer-Mac") or ""):
            raise Down("what answered isn't the daemon")
        if r.status != 200:
            raise Down("the daemon didn't take the request (HTTP %d)" % r.status)
        try:
            return json.loads(raw)
        except ValueError:
            raise Down("the daemon's answer isn't JSON") from None


def read_token(path):
    with open(path, "rb") as f:
        raw = f.read(64)
    t = raw.decode("ascii", "replace").strip()
    if not t or len(raw) >= 64 or any(not (c.isalnum() or c in "-_") for c in t):
        raise ValueError("%s doesn't hold a token" % path)
    return t


# ------------------------------------------------------------------ this machine
def own_addresses():
    """Every address of this machine (IPv4 from the kernel's local table, IPv6 from its interfaces)."""
    out = set()
    try:
        with open("/proc/net/fib_trie") as f:
            last = None
            for line in f:
                s = line.strip()
                m = re.match(r"\|--\s+([0-9.]+)$", s)
                if m:
                    last = m.group(1)
                elif "/32 host LOCAL" in s and last:
                    out.add(last)
    except OSError:
        pass
    try:
        with open("/proc/net/if_inet6") as f:
            for line in f:
                h = line.split()[0]
                out.add(str(ipaddress.IPv6Address(bytes.fromhex(h))))
    except (OSError, ValueError, IndexError):
        pass
    return out


def peer_uid(conn):
    """The uid that owns the other end of a loopback connection, from the kernel's socket tables."""
    lh, lp = conn.getsockname()[:2]
    ph, pp = conn.getpeername()[:2]
    for fn, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        try:
            with open(fn) as f:
                next(f)
                for line in f:
                    parts = line.split()
                    loc, rem, uid = parts[1], parts[2], parts[7]
                    if int(loc.split(":")[1], 16) == pp and int(rem.split(":")[1], 16) == lp:
                        return int(uid)
        except (OSError, StopIteration, IndexError, ValueError):
            continue
    return None


# ------------------------------------------------------------------ TLS
def client_hello_sni(buf):
    """(complete, names) for the bytes read so far: complete is False while more bytes are needed; names is the list
    of SNI host names in the ClientHello, None if the bytes aren't a TLS ClientHello, False if it is longer than
    16 KB (or its records take more than RECORDS_MAX bytes, or more than RECORDS_CAP records), and "ech" if it carries
    Encrypted Client Hello or ESNI (the name the server routes by is then hidden). One reading of the bytes given:
    the proxy keeps a HelloReader across its reads instead."""
    return HelloReader().feed(buf)


class HelloReader:
    """A ClientHello put together from as many TLS records as it takes (round 5 review, L3), read once (round 6
    review, L4): the reader keeps the next record's offset and the handshake so far across feeds, so each byte is
    looked at once, however the records and the reads are cut. Each record's header (handshake, version 3.x, a length
    from 1 to 16 KB) is checked on its own, the handshake's header (ClientHello, its length) once its four bytes are
    in; past RECORDS_CAP records or RECORDS_MAX bytes, too-long."""

    def __init__(self):
        self.buf = bytearray()
        self.i = 0                 # where the next record starts in buf
        self.hs = bytearray()      # the handshake so far, from whole records
        self.records = 0
        self.result = None

    def feed(self, data):
        if self.result is not None:
            return self.result
        self.buf += data
        buf = self.buf
        while True:
            if self.i > RECORDS_MAX or self.records >= RECORDS_CAP:
                return self._end(False)
            i = self.i
            if len(buf) < i + 5:
                return False, []
            ctype, major, ln = buf[i], buf[i + 1], (buf[i + 3] << 8) | buf[i + 4]
            if ctype != 22 or major != 3 or ln == 0:
                return self._end(None)
            if ln > 16384:
                return self._end(False)
            if len(buf) < i + 5 + ln:
                if len(self.hs) < 4:
                    got = bytes(self.hs) + bytes(buf[i + 5:i + 9 - len(self.hs)])
                    if len(got) >= 4:
                        # the handshake's header is in: judged now, without waiting for the rest
                        if got[0] != 1:
                            return self._end(None)
                        if int.from_bytes(got[1:4], "big") > 16384:
                            return self._end(False)
                return False, []
            self.hs += buf[i + 5:i + 5 + ln]
            self.i = i + 5 + ln
            self.records += 1
            if len(self.hs) >= 4:
                if self.hs[0] != 1:
                    return self._end(None)
                need = int.from_bytes(self.hs[1:4], "big")
                if need > 16384:
                    return self._end(False)
                if len(self.hs) >= 4 + need:
                    return self._end(_sni(bytes(self.hs[4:4 + need])))

    def _end(self, names):
        self.result = (True, names)
        return self.result


def _sni(ch):
    try:
        p = 2 + 32                                   # version, random
        sid = ch[p]
        p += 1 + sid
        cs = struct.unpack(">H", ch[p:p + 2])[0]
        p += 2 + cs
        cm = ch[p]
        p += 1 + cm
        if p == len(ch):
            return []
        ext_len = struct.unpack(">H", ch[p:p + 2])[0]
        p += 2
        end = p + ext_len
        if end > len(ch):
            return None
        names = []
        while p + 4 <= end:
            et, el = struct.unpack(">HH", ch[p:p + 4])
            p += 4
            if et in HIDDEN_NAME_EXTENSIONS:
                return "ech"
            if et == 0:
                q, e2 = p + 2, p + el
                while q + 3 <= e2:
                    nt, nl = ch[q], struct.unpack(">H", ch[q + 1:q + 3])[0]
                    q += 3
                    if nt == 0:
                        names.append(ch[q:q + nl].decode("ascii", "replace"))
                    q += nl
            p += el
        return names
    except (IndexError, struct.error):
        return None


# ------------------------------------------------------------------ HTTP heads
def parse_head(raw):
    """(method, target, version, [(name, value)]) of a request head, or Refuse."""
    try:
        text = raw.decode("iso-8859-1")
    except UnicodeDecodeError:
        raise Refuse("bad-request") from None
    lines = text.split("\r\n")
    if any("\r" in ln or "\n" in ln for ln in lines):
        raise Refuse("bad-request")                      # a bare CR or LF inside a line: never read as two
    m = re.fullmatch(r"([A-Z]{1,16}) (\S{1,8192}) HTTP/1\.[01]", lines[0])
    if not m:
        raise Refuse("bad-request")
    headers = []
    for ln in lines[1:]:
        if not ln:
            continue
        if ln[0] in " \t" or ":" not in ln:
            raise Refuse("bad-request")
        k, v = ln.split(":", 1)
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", k):
            raise Refuse("bad-request")
        headers.append((k, v.strip()))
    return m.group(1), m.group(2), lines[0].rsplit(" ", 1)[1], headers


def split_authority(a, default_port):
    """(host, port) of an authority, host:port or [v6]:port; userinfo refused."""
    if "@" in a or not a:
        raise Refuse("bad-host")
    if a.startswith("["):
        i = a.find("]")
        if i < 0:
            raise Refuse("bad-host")
        host, rest = a[:i + 1], a[i + 1:]
    elif a.count(":") > 1:
        raise Refuse("bad-host")
    else:
        host, _, rest = a.partition(":")
        rest = ":" + rest if _ else ""
    if rest:
        if not re.fullmatch(r":[0-9]{1,5}", rest) or not 1 <= int(rest[1:]) <= 65535:
            raise Refuse("bad-host")
        port = int(rest[1:])
    else:
        port = default_port
    try:
        kind, h = N.normalise_host(host)
    except ValueError:
        raise Refuse("bad-host") from None
    return kind, h, port


# ------------------------------------------------------------------ the proxy
class Egress:
    def __init__(self, port, link, who="mark", mark=0x788, agent_uid=None, host="127.0.0.1", resolver=None,
                 policy=None, head_s=HEAD_S, connect_s=CONNECT_S, idle_s=IDLE_S, ask_wait_s=N.ASK_WAIT_S,
                 own=None):
        """resolver and policy are for tests only (never a command-line option or a config key): resolver(host) ->
        [addresses]; policy(address) -> why it is refused, or None."""
        self.port, self.link, self.who, self.mark, self.agent_uid = port, link, who, mark, agent_uid
        self.host = host
        self.resolver = resolver or self._resolve
        self._policy = policy
        self.head_s, self.connect_s, self.idle_s, self.ask_wait_s = head_s, connect_s, idle_s, ask_wait_s
        self.boot = os.urandom(8).hex()
        self.lock = threading.Lock()
        self.refusals = {}             # (host, port, why, ip) -> count, waiting to be told
        self.lost = 0
        self.waiting = []              # connections that haven't asked yet, oldest first
        self.conns = threading.BoundedSemaphore(CONNS_MAX)
        self._own = set(own) if own is not None else own_addresses()
        self._own_at = time.monotonic()
        self._own_fixed = own is not None
        self.stopping = False
        self.sock = None
        self.told_hello = False
        self.retrying = False          # the daemon answers hello "retry later": its state can't be read (round 8, L1)
        self.closes = collections.OrderedDict()    # cid -> the close the daemon hasn't taken yet, oldest first
        self.live = {}                 # cid -> (meter, agent's socket, outside socket, ip, host, port): relaying now
        self.setting = {}              # cid -> (agent's socket, host, port): the daemon said yes, not relaying yet
        self.drained = set()           # cids whose close drain() tells

    # ---------------------------------------------------------------- serving
    def start(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.host, self.port))
        s.listen(128)
        self.sock = s
        threading.Thread(target=self._accept, daemon=True).start()
        threading.Thread(target=self._teller, daemon=True).start()
        return self

    def stop(self):
        """Stop listening: a thread blocked in accept() keeps a closed socket listening, so it is shut down first."""
        self.stopping = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass

    def drain(self, bound=DRAIN_S):
        """Stopping (SIGTERM, a restart), within `bound` seconds in all: stop listening; cut every connection relaying
        now and tell the daemon each one's close with what the meter measured (never less than moved: bytes are counted
        before they are sent); tell the refusal (`refused: egress-stopping`) of each connection the daemon said yes to
        and that isn't relaying yet, and cut it, so it never goes upstream; then the closes kept from earlier, and the
        proxy's own refusals. The process exits right after: what isn't told within the bound is lost with it, a
        close then counted by the daemon's lease backstop at that connection's whole lease, as for a proxy killed."""
        deadline = time.monotonic() + bound
        with self.lock:
            self.stopping = True                         # set with the snapshot: a connection is in it, or sees the
            live = list(self.live.items())               # flag where it would move on (_tunnel), so none is missed
            setting = list(self.setting.items())
            self.drained.update(cid for cid, _ in live)
            self.drained.update(cid for cid, _ in setting)
        self.stop()
        for s_ in [s_ for _, (meter, c, u, ip, host, port) in live for s_ in (c, u)] + [c for _, (c, h, p) in setting]:
            try:
                s_.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                s_.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        told = 0
        bodies = [(cid, {"cid": cid, "up": meter["up"], "down": meter["down"], "why": "cut: egress stopped", "ip": ip,
                         "measured": True, "host": host, "port": port}, True)
                  for cid, (meter, c, u, ip, host, port) in live]
        bodies += [(cid, {"cid": cid, "up": 0, "down": 0, "why": "refused: egress-stopping", "ip": None,
                          "measured": True, "host": host, "port": port}, False) for cid, (c, host, port) in setting]
        for cid, body, relaying in bodies:
            if self._tell_close(body, deadline):
                told += relaying
            else:
                with self.lock:
                    self.closes[cid] = body
        # then the closes kept while the daemon was away, oldest first, and the proxy's own refusals, while there is
        # time
        with self.lock:
            kept = [(cid, b) for cid, b in self.closes.items() if cid not in self.drained]
        for cid, body in kept:
            if not self._tell_close(body, deadline):
                break
            with self.lock:
                self.closes.pop(cid, None)
        while (self.refusals or self.lost) and deadline - time.monotonic() > 0.05:
            if not self.flush_refusals(timeout=deadline - time.monotonic()):
                break
        return told

    def _tell_close(self, body, deadline):
        left = deadline - time.monotonic()
        try:
            return left > 0.05 and not self.link.post("egress/close", body, timeout=left).get("retry")
        except Down:
            return False

    def _accept(self):
        while not self.stopping:
            try:
                c, _ = self.sock.accept()
            except OSError:
                if self.stopping:
                    return
                time.sleep(0.05)
                continue
            if not self.conns.acquire(blocking=False):
                c.close()
                self._refused(None, None, "busy")
                continue
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _down(self):
        """The daemon didn't answer: hello is said again when it does (round 4 review, M1), before anything kept is
        told, so a daemon that restarted meanwhile hears from this start first."""
        self.told_hello = False

    def _teller(self):
        """Says hello once the daemon answers (closing what an earlier start left open), then sends every close it
        kept while the daemon was away, then the proxy's own refusals; a second apart, backing off to 8 seconds while
        the daemon doesn't answer."""
        wait = 1.0
        while not self.stopping:
            ok = True
            if not self.told_hello:
                ok = self.say_hello()
            if not ok and self.retrying:
                self.flush_refusals()            # the daemon answers, its state unreadable: refusals, not closes
            if ok:
                ok = self.flush_closes()
            if ok:
                self.flush_refusals()
            wait = 1.0 if (ok and self.told_hello) or self.retrying else min(wait * 2, TELL_BACKOFF_MAX)
            time.sleep(wait)

    def say_hello(self):
        """Hello to the daemon; False if it didn't take it. "Retry later" (its state can't be read, round 7 review
        L2) isn't taken: hello is said again, and the closes kept, until the state is back; meanwhile the daemon
        answers, so the proxy's own refusals are told (round 8 review, L1): they count in that time's totals."""
        try:
            self.retrying = bool(self.link.post("egress/hello", {"boot": self.boot}).get("retry"))
            self.told_hello = not self.retrying
        except Down:
            self.told_hello = self.retrying = False
        return self.told_hello

    def flush_closes(self):
        """Sends the closes kept, oldest first; False if the daemon stopped answering partway."""
        while True:
            with self.lock:
                if not self.closes:
                    return True
                cid, body = next(iter(self.closes.items()))
            try:
                if self.link.post("egress/close", body).get("retry"):
                    self._down()                 # kept: told again, after a fresh hello, once the state is back
                    return False
            except Down:
                self._down()
                return False
            with self.lock:
                if self.closes.get(cid) is body:
                    self.closes.pop(cid)

    def flush_refusals(self, timeout=None):
        """Tells up to 64 of the proxy's own refusals; False if the daemon didn't take them."""
        with self.lock:
            items = list(self.refusals.items())[:64]
            lost = self.lost
        if lost and len(items) < 64:
            # refusals past the 256 kept while the daemon was away: told as one count once it answers again
            items.append(((None, None, "lost", None), lost))
        if not items:
            return True
        body = []
        for (host, port, why, ip), n in items:
            it = {"why": why, "count": n}
            if host:
                it["host"], it["port"] = host, port
            if ip:
                it["ip"] = ip
            body.append(it)
        try:
            self.link.post("egress/refused", {"items": body}, timeout=timeout)
        except Down:
            self._down()
            return False
        with self.lock:
            for k, n in items:
                if k == (None, None, "lost", None):
                    self.lost -= n
                    continue
                left = self.refusals.get(k, 0) - n
                if left > 0:
                    self.refusals[k] = left
                else:
                    self.refusals.pop(k, None)
        return True

    def _refused(self, host, port, why, ip=None):
        k = (host, port, why, ip)
        with self.lock:
            if k in self.refusals or len(self.refusals) < REFUSALS_KEPT:
                self.refusals[k] = self.refusals.get(k, 0) + 1
            else:
                self.lost += 1

    # ---------------------------------------------------------------- one connection
    def _one(self, c):
        try:
            self._serve(c)
        except Exception as e:
            # a fault before a connection was opened with the daemon: a refusal row, with the fault's kind only
            self._refused(None, None, "error-" + re.sub(r"[^a-z0-9]", "", type(e).__name__.lower())[:24])
        finally:
            try:
                c.close()
            except OSError:
                pass
            self.conns.release()

    def _is_agent(self, c):
        if self.who == "mark":
            try:
                return c.getsockopt(socket.SOL_SOCKET, SO_MARK) == self.mark
            except OSError:
                return False
        if self.who == "uid":
            return self.agent_uid is not None and peer_uid(c) == self.agent_uid
        return False

    def _answer(self, c, status, line, why=None):
        """A refusal: the line in the body, and its kind in X-Trigpoint-Why (the daemon's own judgement, as
        not-listed, or the proxy's, as daemon when the daemon can't be asked), which a client that doesn't show a
        CONNECT answer's body (curl) shows with -v."""
        body = ("[trigpoint-egress] %s\n" % line).encode("utf-8", "replace")
        reason = {403: "Forbidden", 502: "Bad Gateway", 503: "Service Unavailable", 400: "Bad Request"}.get(
            status, "Refused")
        w = why if isinstance(why, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,31}", why) else "refused"
        try:
            c.sendall(b"HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\n"
                      b"X-Trigpoint-Why: %s\r\nConnection: close\r\n\r\n" % (status, reason.encode(), len(body),
                                                                         w.encode()) + body)
        except OSError:
            pass

    def _read_head(self, c):
        """The request head, within head_s and HEAD_MAX; and what came after it."""
        deadline = time.monotonic() + self.head_s
        buf = b""
        while b"\r\n\r\n" not in buf:
            left = deadline - time.monotonic()
            if left <= 0:
                raise Refuse("slow")
            if len(buf) > HEAD_MAX:
                raise Refuse("too-long")
            c.settimeout(left)
            try:
                b = c.recv(4096)
            except socket.timeout:
                raise Refuse("slow") from None
            if not b:
                raise Refuse("gone")
            buf += b
        head, _, rest = buf.partition(b"\r\n\r\n")
        if len(head) > HEAD_MAX:
            raise Refuse("too-long")
        return head, rest

    def _serve(self, c):
        if not self._is_agent(c):
            self._refused(None, None, "not-the-agent")
            return
        with self.lock:
            self.waiting.append(c)
            if len(self.waiting) > WAIT_MAX:
                old = self.waiting.pop(0)
                try:
                    old.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        try:
            try:
                head, rest = self._read_head(c)
            finally:
                with self.lock:
                    if c in self.waiting:
                        self.waiting.remove(c)
            method, target, _, headers = parse_head(head)
            hosts = [v for k, v in headers if k.lower() == "host"]
            if len(hosts) > 1:
                raise Refuse("bad-request")
            if method != "CONNECT":
                # plain HTTP isn't carried in v1: refused before the daemon is asked, and a row, with the host the
                # request names where it names one
                host = port = None
                m = re.fullmatch(r"http://([^/?#]+)[^#]*", target, re.I)
                if m:
                    try:
                        _, host, port = split_authority(m.group(1), 80)
                    except Refuse:
                        host = port = None
                raise Refuse("plain-http", "refused: plain HTTP isn't carried: the allowlist's hosts are reached over "
                             "TLS (https), through CONNECT", host, port)
            kind, host, port = split_authority(target, 443)
            if hosts:
                hk, hh, hp = split_authority(hosts[0], port)
                if (hh, hp) != (host, port):
                    raise Refuse("host-mismatch", host=host, port=port)
            self._tunnel(c, kind, host, port, rest)
        except Refuse as r:
            if r.why != "gone":
                self._refused(r.host, r.port, r.why, r.ip)
                self._answer(c, r.status, r.line or "refused: %s" % r.why, r.why)

    # ---------------------------------------------------------------- asking
    def _open(self, c, kind, host, port, conn_kind):
        """Ask the daemon; wait on an ask. The connection id, or Refuse."""
        cid = os.urandom(8).hex()
        ask = None
        deadline = time.monotonic() + self.ask_wait_s
        while True:
            try:
                v = self.link.post("egress/open", {"cid": cid, "host": host, "port": port, "kind": conn_kind,
                                                   "boot": self.boot, "ask": ask})
            except Down:
                self._down()
                raise Refuse("daemon", "refused: the daemon can't be asked, so nothing goes out", host, port,
                             status=503) from None
            if v.get("verdict") == "allowed":
                return cid, v
            if v.get("verdict") == "ask" and ask is None:
                ask = v.get("ask")
                while True:
                    if time.monotonic() > deadline:
                        self._refused(host, port, "ask-unanswered")
                        raise _Told("refused: the owner didn't answer in time", "ask-unanswered")
                    time.sleep(ASK_POLL_S if self.ask_wait_s >= 30 else 0.2)
                    if _gone(c):
                        self._refused(host, port, "ask-gone")
                        raise _Told("gone")
                    try:
                        st = self.link.post("egress/ask", {"ask": ask})
                    except Down:
                        self._down()
                        continue
                    if st.get("status") == "approved":
                        break
                    if st.get("status") != "waiting":
                        self._refused(host, port, "ask-no")
                        raise _Told(st.get("line") or "refused: the owner didn't allow it", "ask-no")
                continue
            raise _Told(v.get("line") or "refused", v.get("why"))

    def policy(self, ip):
        if self._policy is not None:
            return self._policy(ip)
        if not self._own_fixed and time.monotonic() - self._own_at > OWN_EVERY_S:
            self._own, self._own_at = own_addresses(), time.monotonic()
        return N.addr_refused(ip, self._own)

    @staticmethod
    def _resolve(host, getaddrinfo=None):
        """The addresses a signed name has, looked up as an absolute name (a trailing dot), so it never falls back to
        the box's search domains (round 7 review, N3): a lapsed name can't become name.<search domain>."""
        out = []
        name = host if host.endswith(".") else host + "."
        for fam, _, _, _, sa in (getaddrinfo or socket.getaddrinfo)(name, None, type=socket.SOCK_STREAM):
            if sa[0] not in out:
                out.append(sa[0])
        return out

    def _addresses(self, kind, host):
        """The addresses to try, every one public, or Refuse (dns, private-address)."""
        if kind != "name":
            why = self.policy(host)
            if why:
                raise Refuse("private-address", ip=host)
            return [host]
        try:
            addrs = list(self.resolver(host))
        except (OSError, UnicodeError, ValueError):
            raise Refuse("dns") from None
        if not addrs:
            raise Refuse("dns")
        for a in addrs:
            if self.policy(a):
                raise Refuse("private-address", ip=a)
        return addrs

    def _connect(self, addrs, port):
        for a in addrs:
            s = None
            try:
                fam = socket.AF_INET6 if ":" in a else socket.AF_INET
                s = socket.socket(fam, socket.SOCK_STREAM)
                s.settimeout(self.connect_s)
                s.connect((a, port))
                return s, a
            except OSError:
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
        return None, None

    # ---------------------------------------------------------------- TLS through CONNECT
    def _tunnel(self, c, kind, host, port, rest):
        try:
            cid, lease = self._open(c, kind, host, port, "tls")
        except _Told as t:
            if str(t) != "gone":
                self._answer(c, 403, str(t), t.why)
            return
        with self.lock:
            stopping = self.stopping                     # read with drain()'s snapshot: in it, or refused here
            if not stopping:
                self.setting[cid] = (c, host, port)
        if stopping:
            self._close(cid, 0, 0, "refused: egress-stopping", None, host, port)
            return
        up = down = 0
        why, ip = "closed", None
        # what moved, kept outside the relay, so a fault in it still knows (round 6 review, L1)
        meter = {"up": 0, "down": 0}
        try:
            try:
                c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                hello, names = self._read_hello(c, rest)
                if names is False:
                    raise Refuse("too-long")
                if names is None:
                    raise Refuse("not-tls")
                if names == "ech":
                    # the name the server routes by is encrypted: refused before anything goes upstream
                    raise Refuse("ech", "refused: the client hid the name it asked for (ECH)")
                want = host if kind == "name" else None
                if want is None:
                    if names and names != [host]:
                        raise Refuse("sni-mismatch")
                elif not names:
                    raise Refuse("no-sni")
                else:
                    got = [n.lower().rstrip(".") for n in names]
                    if got != [want]:
                        raise Refuse("sni-mismatch")
                addrs = self._addresses(kind, host)
                # judged again by the daemon right before the outside connection opens (round 3 review, L2): a pause,
                # a list change or a limit reached since the CONNECT refuses it, and nothing goes out
                lease = self._recheck(cid)
            except Refuse as r:
                self._close_mine(cid, 0, 0, "refused: %s" % r.why, r.ip, host, port)
                why = None
                return
            if self.stopping:                            # the proxy is stopping: nothing new goes upstream (drain()
                why = None                               # told the daemon this one's refusal)
                return
            u, ip = self._connect(addrs, port)
            if u is None:
                why = "connect-failed"
                return
            self._tell_ip(cid, ip)
            with self.lock:
                stopping = self.stopping                 # read with drain()'s snapshot: moved from setting up to
                if not stopping:                         # relaying before it, or left to drain(), never in between
                    self.setting.pop(cid, None)
                    self.live[cid] = (meter, c, u, ip, host, port)
            if stopping:
                try:
                    u.close()
                except OSError:
                    pass
                why = None
                return
            try:
                try:
                    # and once more right before the first bytes go up; the lease's clock starts from this answer
                    lease = self._recheck(cid)
                except Refuse as r:
                    why = "cut: %s" % r.why
                    return
                up, down, why = self._relay(cid, lease, c, u, hello, meter)
                if why.startswith("cut"):
                    # a cut is a cut: what the kernel still holds to send either way is dropped, not delivered
                    for s_ in (c, u):
                        try:
                            s_.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                        except OSError:
                            pass
            finally:
                with self.lock:
                    self.live.pop(cid, None)
                try:
                    u.close()
                except OSError:
                    pass
        except OSError:
            why = "closed" if why is not None else None  # the agent went away mid-way
            up, down = meter["up"], meter["down"]
        except Exception as e:
            # a fault: the connection is closed at once, and its row says so, with the fault's kind only, and what the
            # meter measured moving
            if why is not None:
                why = "error: %s" % re.sub(r"[^a-z0-9]", "", type(e).__name__.lower())[:40]
            up, down = meter["up"], meter["down"]
        finally:
            with self.lock:
                self.setting.pop(cid, None)
            if why is not None:
                self._close_mine(cid, up, down, why, ip, host, port)

    def _close_mine(self, cid, up, down, why, ip, host=None, port=None):
        """A connection's close, unless drain() told it (a connection cut, or refused, by stopping)."""
        with self.lock:
            if cid in self.drained:
                return
        self._close(cid, up, down, why, ip, host, port)

    def _read_hello(self, c, buf):
        """(the bytes read, what the ClientHello says): one HelloReader across every read, so each byte is read once."""
        deadline = time.monotonic() + self.head_s
        reader = HelloReader()
        new = buf
        while True:
            done, names = reader.feed(new)
            if done:
                return bytes(reader.buf), names
            if len(reader.buf) > HELLO_MAX:
                raise Refuse("too-long")
            left = deadline - time.monotonic()
            if left <= 0:
                raise Refuse("slow")
            c.settimeout(left)
            try:
                b = c.recv(4096)
            except socket.timeout:
                raise Refuse("slow") from None
            if not b:
                raise Refuse("gone")
            new = b

    # ---------------------------------------------------------------- relaying, within leases
    def _relay(self, cid, lease, c, u, first, meter=None):
        """Bytes both ways. Up is what the agent sends (its ClientHello first), down what comes back. Returns (up,
        down, why it ended). The counts are kept in meter (the caller's), so they outlive a fault here."""
        st = meter if meter is not None else {}
        st.update({"up": 0, "down": 0, "lu": lease["lease_up"], "ld": lease["lease_down"],
                   "until": time.monotonic() + lease.get("lease_s", N.LEASE_S) - 5, "ou": None, "od": None})

        def renew():
            try:
                v = self.link.post("egress/more", {"cid": cid, "up": st["up"], "down": st["down"]})
            except Down:
                self._down()
                raise _Cut("cut: daemon")
            if v.get("verdict") != "allowed":
                raise _Cut("cut: %s" % (v.get("why") or "refused"))
            st["lu"], st["ld"] = v["lease_up"], v["lease_down"]
            st["ou"], st["od"] = v.get("over_up"), v.get("over_down")
            st["until"] = time.monotonic() + v.get("lease_s", N.LEASE_S) - 5

        # non-blocking, with a buffer each way: a side is read only while the other side's buffer is empty, and
        # the loop wakes by the lease's clock whatever either side does, so a stalled reader or writer never stops the
        # renewals (a pause, a limit or a list change cuts within the lease; round 2 review, L4)
        bufs = {"up": bytearray(first), "down": bytearray()}
        dest = {"up": u, "down": c}
        lease_of = {"up": ("lu", "ou"), "down": ("ld", "od")}

        def flush(direction):
            buf = bufs[direction]
            lk, ok = lease_of[direction]
            room = st[lk] - st[direction]
            if room <= 0:
                renew()
                room = st[lk] - st[direction]
                if room <= 0:
                    raise _Cut("cut: %s" % (st[ok] or "lease"))
            chunk = bytes(buf[:min(room, CHUNK)])
            # counted before it is sent, and taken back for what didn't go: a meter read meanwhile (the drain's, from
            # another thread) is never short of what moved, only over by what is about to
            st[direction] += len(chunk)
            try:
                n = dest[direction].send(chunk)
            except (BlockingIOError, InterruptedError):
                st[direction] -= len(chunk)
                return 0
            except OSError:
                st[direction] -= len(chunk)
                raise
            st[direction] -= len(chunk) - n
            del buf[:n]
            return n

        try:
            c.setblocking(False)
            u.setblocking(False)
            reading_client = True
            host_done = shut = False
            last = time.monotonic()
            while True:
                now = time.monotonic()
                if now >= st["until"]:
                    renew()
                if now - last > self.idle_s:
                    return st["up"], st["down"], "idle"
                if host_done and not bufs["down"]:
                    return st["up"], st["down"], "closed"
                rl = []
                if reading_client and not bufs["up"]:
                    rl.append(c)
                if not host_done and not bufs["down"]:
                    rl.append(u)
                wl = [dest[d] for d in ("up", "down") if bufs[d]]
                wait = max(0.05, min(st["until"] - now, self.idle_s - (now - last), 5))
                r, w, _ = select.select(rl, wl, [], wait)
                for direction in ("up", "down"):
                    if dest[direction] in w and bufs[direction]:
                        if flush(direction):
                            last = time.monotonic()
                for s_ in r:
                    try:
                        data = s_.recv(CHUNK)
                    except (BlockingIOError, InterruptedError):
                        continue
                    except OSError:
                        data = b""
                    if not data:
                        if s_ is u:
                            host_done = True       # what it sent before closing still goes to the agent
                            continue
                        # the client stopped sending: half-close the host's side once its buffer is sent (below),
                        # and take what comes back
                        reading_client = False
                        continue
                    last = time.monotonic()
                    bufs["up" if s_ is c else "down"].extend(data)
                if not reading_client and not bufs["up"] and not shut:
                    shut = True
                    try:
                        u.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
        except _Cut as x:
            return st["up"], st["down"], str(x)
        except OSError:
            return st["up"], st["down"], "closed"

    def _recheck(self, cid):
        """The daemon judges the connection again (egress/more, nothing moved yet): its fresh lease, or Refuse."""
        try:
            v = self.link.post("egress/more", {"cid": cid, "up": 0, "down": 0})
        except Down:
            self._down()
            raise Refuse("daemon") from None
        if v.get("verdict") != "allowed":
            raise Refuse(v.get("why") if isinstance(v.get("why"), str) and re.fullmatch(r"[a-z][a-z0-9-]{0,31}",
                                                                                         v.get("why")) else "refused")
        return v

    def _tell_ip(self, cid, ip):
        try:
            self.link.post("egress/ip", {"cid": cid, "ip": ip})
        except Down:
            self._down()
            pass

    def _close(self, cid, up, down, why, ip, host=None, port=None):
        """Tells the daemon a connection ended; if it can't be told now, the close is kept and sent (after a fresh
        hello) when the daemon answers again (round 4 review, M1)."""
        # measured: the counts are what the proxy's meter saw move (a refund may follow only such counts); the host and
        # port too, so a daemon whose state started again since can still write its end (round 8 review, L6)
        body = {"cid": cid, "up": up, "down": down, "why": why, "ip": ip, "measured": True}
        if host:
            body["host"], body["port"] = host, port
        if not self.closes and self.told_hello:
            try:
                if not self.link.post("egress/close", body).get("retry"):
                    return
                self._down()                     # "retry later" (round 7 review, L2): kept, as when the daemon is down
            except Down:
                self._down()
        with self.lock:
            self.closes[cid] = body
            while len(self.closes) > CLOSES_KEPT:
                self.closes.popitem(last=False)


class _Told(Exception):
    """The daemon's (or the owner's) no, with the line the agent is told, and its kind."""

    def __init__(self, line, why=None):
        super().__init__(line)
        self.why = why


class _Cut(Exception):
    """A connection cut mid-way, with why."""


def _gone(c):
    try:
        r, _, _ = select.select([c], [], [], 0)
        if r:
            return c.recv(1, socket.MSG_PEEK) == b""
    except OSError:
        return True
    return False


# ------------------------------------------------------------------ the command
def main(argv=None):
    ap = argparse.ArgumentParser(prog="trigpoint-egress", description="the egress proxy of the signed allowlist: the "
                                 "agent's only way to an outside host (DAEMON_SPEC D24)")
    from . import __version__
    ap.add_argument("--version", action="version", version="trigpoint-egress " + __version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("serve")
    p.add_argument("--port", type=int, default=788, help="where it listens, on 127.0.0.1 (788 on a box)")
    p.add_argument("--daemon-port", type=int, default=782, help="the daemon's agent port (782 on a box)")
    p.add_argument("--token-file", required=True, help="the proxy's copy of the daemon's egress.token")
    p.add_argument("--who", choices=("mark", "uid"), default="mark",
                   help="how the agent's user is known: the wall's mark on its packets (a box), or its uid")
    p.add_argument("--mark", default="0x788", help="the wall's mark (default 0x788)")
    p.add_argument("--agent-user", default="agent", help="the agent's user, for --who uid")
    a = ap.parse_args(argv)
    try:
        token = read_token(a.token_file)
    except (OSError, ValueError) as e:
        print("trigpoint-egress: refused: %s" % e, file=sys.stderr)
        return 2
    uid = None
    if a.who == "uid":
        import pwd
        try:
            uid = pwd.getpwnam(a.agent_user).pw_uid
        except KeyError:
            print("trigpoint-egress: refused: no user %s" % a.agent_user, file=sys.stderr)
            return 2
    try:
        import ctypes
        ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0)      # not dumpable: its memory holds egress.token
    except (OSError, AttributeError):
        pass
    e = Egress(a.port, Link(a.daemon_port, token), who=a.who, mark=int(a.mark, 0), agent_uid=uid)
    # SIGTERM (systemctl stop or restart), from the start on: the open connections' closes told with what moved, then
    # out
    import signal
    done = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: done.set())
    try:
        e.start()
    except OSError as x:
        print("trigpoint-egress: refused: can't listen on 127.0.0.1:%d (%s)" % (a.port, x), file=sys.stderr)
        return 2
    print("trigpoint-egress: listening on 127.0.0.1:%d for the agent's user; asking the daemon on %d"
          % (a.port, a.daemon_port), file=sys.stderr)
    try:
        while not done.wait(3600):
            pass
    except KeyboardInterrupt:
        pass
    n = e.drain()
    print("trigpoint-egress: stopping: %d open connection%s told closed" % (n, "" if n == 1 else "s"), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
