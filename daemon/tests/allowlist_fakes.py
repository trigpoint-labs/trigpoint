# SPDX-License-Identifier: Apache-2.0
"""Fake outside hosts for the allowlist's proxy tests (PREREG_ALLOWLIST_V1.md): a TLS host and a plain HTTP host on
127.0.0.1 (on P's ports), each answering /hello, /sink (reads a body), /r?to=URL (a 302) and a WebSocket echo
at /ws; a test certificate made by openssl at test time in a scratch folder, never committed; and small clients that
go through the proxy. Standard library only."""
import base64
import hashlib
import os
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import urllib.parse

from kit import port


def P(n):
    """An allowlist test's port: written 21680 to 21699, it is port(7800) to port(7819), moved by TPD_TEST_PORT_BASE
    as every test port is (21620 to 21639 with the base 21600, 19120 to 19139 with CI's 19100). A port the system
    picks would do too, but these tests name their ports in a few places at once (a host line, a proxy's address)."""
    if not 21680 <= n <= 21699:
        raise ValueError("an allowlist test port is written 21680 to 21699")
    return port(7800 + (n - 21680))

NAMES = ["a.example", "b.example", "c.example", "ok.example", "up.example", "ws.example", "ask.example",
         "red-a.example", "red-b.example", "red-c.example", "other.example", "api.example.com", "slow.example",
         "pause.example", "down.example", "rebind.example", "dns.example", "door.example"]


def make_cert(folder):
    """A test CA, and a TLS certificate for NAMES and 127.0.0.1 signed by it, made with openssl now."""
    ca_key, ca = os.path.join(folder, "ca.key"), os.path.join(folder, "ca.pem")
    key, csr, crt = (os.path.join(folder, n) for n in ("host.key", "host.csr", "host.pem"))
    ext = os.path.join(folder, "ext.cnf")
    run = lambda *a: subprocess.run(a, check=True, capture_output=True)
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca_key, "-out", ca, "-days", "2",
        "-subj", "/CN=trigpoint allowlist test CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash")
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", csr, "-subj", "/CN=a.example")
    with open(ext, "w") as f:
        f.write("subjectAltName=" + ",".join(["DNS:%s" % n for n in NAMES] + ["IP:127.0.0.1"]) + "\n"
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
    run("openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-out", crt, "-days",
        "2", "-extfile", ext)
    return ca, crt, key


class Host:
    """A fake outside host: TLS (with the test certificate) or plain. .conns counts connections, .requests lists
    (method, path, host header, body length), .received counts body bytes."""

    def __init__(self, port, tls=None):
        self.port, self.tls = port, tls
        self.conns = 0
        self.requests = []
        self.received = 0
        self.lock = threading.Lock()
        host = self

        class H(socketserver.BaseRequestHandler):
            def handle(self):
                s = self.request
                with host.lock:
                    host.conns += 1
                try:
                    if host.tls:
                        s = host.tls.wrap_socket(s, server_side=True)
                    host._serve(s)
                except Exception:
                    pass
                finally:
                    try:
                        s.close()
                    except OSError:
                        pass

        socketserver.ThreadingTCPServer.allow_reuse_address = True
        self.srv = socketserver.ThreadingTCPServer(("127.0.0.1", port), H)
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()

    def _serve(self, s):
        f = s.makefile("rb")
        while True:
            line = f.readline(65536)
            if not line:
                return
            method, path, _ = line.decode("latin-1").split(" ", 2)
            hdrs = {}
            while True:
                h = f.readline(65536)
                if h in (b"\r\n", b"\n", b""):
                    break
                k, _, v = h.decode("latin-1").partition(":")
                hdrs[k.strip().lower()] = v.strip()
            n = int(hdrs.get("content-length") or 0)
            got = 0
            while got < n:
                b = f.read(min(65536, n - got))
                if not b:
                    break
                got += len(b)
                with self.lock:
                    self.received += len(b)
            with self.lock:
                self.requests.append((method, path, hdrs.get("host"), got))
            u = urllib.parse.urlsplit(path)
            if u.path == "/ws" and hdrs.get("upgrade", "").lower() == "websocket":
                acc = base64.b64encode(hashlib.sha1((hdrs["sec-websocket-key"] +
                                                     "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
                s.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                          b"Sec-WebSocket-Accept: " + acc + b"\r\n\r\n")
                while True:
                    op, data = ws_read(f)
                    if op is None or op == 8:
                        return
                    s.sendall(ws_frame(data, mask=False))
            if u.path == "/r":
                to = urllib.parse.parse_qs(u.query)["to"][0]
                body = b"moved"
                s.sendall(b"HTTP/1.1 302 Found\r\nLocation: %s\r\nContent-Length: %d\r\n\r\n" % (to.encode(),
                                                                                                    len(body)) + body)
            else:
                body = ("hello from %s (%d bytes read)" % (hdrs.get("host"), got)).encode()
                s.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n" % len(body)
                          + body)
            if hdrs.get("connection", "").lower() == "close":
                return


def ws_frame(data, mask=True):
    b = bytearray([0x82])
    n = len(data)
    if n < 126:
        b.append((0x80 if mask else 0) | n)
    elif n < 65536:
        b.append((0x80 if mask else 0) | 126)
        b += struct.pack(">H", n)
    else:
        b.append((0x80 if mask else 0) | 127)
        b += struct.pack(">Q", n)
    if mask:
        k = os.urandom(4)
        b += k
        data = bytes(x ^ k[i % 4] for i, x in enumerate(data))
    return bytes(b) + data


def ws_read(f):
    h = f.read(2)
    if len(h) < 2:
        return None, None
    op, n = h[0] & 0x0F, h[1] & 0x7F
    masked = h[1] & 0x80
    if n == 126:
        n = struct.unpack(">H", f.read(2))[0]
    elif n == 127:
        n = struct.unpack(">Q", f.read(8))[0]
    k = f.read(4) if masked else None
    data = f.read(n)
    if k:
        data = bytes(x ^ k[i % 4] for i, x in enumerate(data))
    return op, data


# ------------------------------------------------------------------ clients through the proxy
def connect(proxy_port, host, port, extra=b""):
    """A raw CONNECT; (socket, the proxy's status line, the rest of its head)."""
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=20)
    s.sendall(b"CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n%s\r\n" % (host.encode(), port, host.encode(), port, extra))
    head = b""
    while b"\r\n\r\n" not in head:
        b = s.recv(4096)
        if not b:
            break
        head += b
    first = head.split(b"\r\n", 1)[0].decode("latin-1")
    return s, first, head


def tls_get(proxy_port, ca, host, port, path="/hello", sni=None, body=b"", method="GET"):
    """Through the proxy, TLS to host:port, one request; (status line, body) or raises."""
    s, first, head = connect(proxy_port, host, port)
    if " 200 " not in first:
        s.close()
        return first, head.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in head else b""
    ctx = ssl.create_default_context(cafile=ca)
    if sni is False:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        t = ctx.wrap_socket(s, server_hostname=None)
    else:
        t = ctx.wrap_socket(s, server_hostname=sni or host)
    t.sendall(b"%s %s HTTP/1.1\r\nHost: %s:%d\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (
        method.encode(), path.encode(), host.encode(), port, len(body)) + body)
    out = b""
    while True:
        try:
            b = t.recv(65536)
        except (ssl.SSLError, OSError):
            break
        if not b:
            break
        out += b
    t.close()
    head, _, rest = out.partition(b"\r\n\r\n")
    return head.split(b"\r\n", 1)[0].decode("latin-1"), rest


def scratch():
    base = os.environ.get("TPA_SCRATCH") or os.environ.get("TMPDIR") or tempfile.gettempdir()
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(prefix="tpa-", dir=base)


def client_hello(host):
    """A real TLS ClientHello naming host, as the first bytes a client sends after CONNECT."""
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    o = ssl.create_default_context().wrap_bio(inc, out, server_hostname=host)
    try:
        o.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def with_extension(hello, ext_type, payload):
    """A ClientHello (one TLS record, as client_hello() makes) with one more extension at the end of its list: the
    record's, the handshake's and the extensions' lengths made to fit."""
    assert hello[0] == 22 and hello[5] == 1
    body = bytearray(hello[9:])
    p = 2 + 32
    p += 1 + body[p]
    p += 2 + struct.unpack(">H", bytes(body[p:p + 2]))[0]
    p += 1 + body[p]
    ext_len = struct.unpack(">H", bytes(body[p:p + 2]))[0]
    ext = struct.pack(">HH", ext_type, len(payload)) + payload
    body[p:p + 2] = struct.pack(">H", ext_len + len(ext))
    body += ext
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + bytes(body)
    return bytes(hello[:3]) + struct.pack(">H", len(hs)) + hs


def split_records(hello, sizes):
    """A ClientHello (one TLS record) sent as several records: the handshake's bytes cut at the sizes given (the rest
    in the last), each record with its own header."""
    head, hs = hello[:3], hello[5:]
    out, p = b"", 0
    for n in list(sizes) + [len(hs)]:
        part = hs[p:p + n]
        if not part:
            break
        out += head + struct.pack(">H", len(part)) + part
        p += len(part)
    return out
