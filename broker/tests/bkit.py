# SPDX-License-Identifier: Apache-2.0
"""Test kit for the broker: canary tokens of the real shapes, a stand-in daemon that answers tools/check as the daemon
does (MACed and signed), and a broker config around the fake GitHub server. Ports 18800-18899, or the range TPB_PORTS gives."""
import base64
import hashlib
import hmac
import http.server
import json
import os
import random
import secrets
import shutil
import string
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DAEMON = os.path.abspath(os.environ.get("TRIGPOINT_DAEMON") or os.path.join(ROOT, "..", "daemon"))
DISC = os.path.abspath(os.environ.get("TRIGPOINT_DISC") or os.path.join(ROOT, "..", "disc"))
os.environ["TRIGPOINT_DAEMON"] = DAEMON
# every folder a test makes is under the checkout's scratch/ (or TPB_SCRATCH), never elsewhere
SCRATCH = os.path.abspath(os.environ.get("TPB_SCRATCH") or os.path.join(ROOT, "scratch", "tmp"))
os.makedirs(SCRATCH, exist_ok=True)
tempfile.tempdir = SCRATCH
os.environ["TMPDIR"] = SCRATCH
os.environ["TRIGPOINT_DISC"] = DISC
for p in (ROOT, DAEMON, DISC):
    if p not in sys.path:
        sys.path.insert(0, p)

from trigpoint_daemon import tpcrypto as C  # noqa: E402

PYTHON = os.path.realpath(sys.executable)
FAKE = os.path.join(HERE, "fake_github_mcp.py")
FIXTURE = os.path.join(HERE, "fixtures", "github_tools.json")
MAP = os.path.join(ROOT, "maps", "github.json")
SLACK = os.path.join(ROOT, "trigpoint_broker", "connectors", "slack_mcp.py")
SLACK_MAP = os.path.join(ROOT, "maps", "slack.json")


def port_range(value=None):
    """The ports the suite may take: TPB_PORTS=LO-HI, any range of unprivileged ports given (so a suite can be moved
    wherever the machine has room: J19 generalist L3, J20 generalist L5), else 18800-18899. A value that isn't such a
    range is refused."""
    value = os.environ.get("TPB_PORTS", "") if value is None else value
    if not value:
        return 18800, 18899
    lo, sep, hi = value.partition("-")
    if not (sep and lo.isdigit() and hi.isdigit() and 1024 <= int(lo) <= int(hi) <= 65535):
        raise RuntimeError("TPB_PORTS is LO-HI, two port numbers from 1024 to 65535, not %r" % value)
    return int(lo), int(hi)


PORTS = port_range()
_next_port = [PORTS[0] + (os.getpid() % 5) * 10 % (PORTS[1] - PORTS[0] + 1)]


def free_port():
    """A port in the suite's range (PORTS: 18800-18899, or TPB_PORTS) that nothing holds now: the next one round, so
    a port a closed test held comes back."""
    import socket
    lo, hi = PORTS
    n = hi - lo + 1
    for _ in range(n):
        p = _next_port[0]
        _next_port[0] = lo + (p - lo + 1) % n
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port in %d-%d" % PORTS)


def _alnum(n):
    return "".join(random.SystemRandom().choice(string.ascii_letters + string.digits) for _ in range(n))


def canary_github():
    return "ghp_" + _alnum(36)


def canary_github_fine():
    return "github_pat_" + _alnum(22) + "_" + _alnum(59)


def canary_slack():
    return "xoxb-%d-%d-%s" % (random.randint(10 ** 11, 10 ** 12), random.randint(10 ** 11, 10 ** 12), _alnum(24))


# tools beyond GitHub's default set that the bench calls: the shipped map keeps them hidden (J3 method change), and
# the bench serves them as an owner would who audited them and took hide out of their entries
BENCH_UNHIDE = ("delete_repository", "create_repository_ruleset", "add_sub_issue", "discussion_comment_write",
                "projects_get", "resolve_review_thread", "unresolve_review_thread", "issue_dependency_write",
                "list_notifications", "mark_all_notifications_read")


def test_map(dirname, extra=None, unhide=BENCH_UNHIDE):
    """The shipped GitHub map, with the fake's debug tool hidden, the tools in unhide served (and anything else a test
    adds)."""
    with open(MAP) as f:
        m = json.load(f)
    for n in unhide or ():
        m["tools"][n].pop("hide", None)
    m["tools"]["x_debug_env"] = {"hide": 1}
    m["tools"].update(extra or {})
    p = os.path.join(dirname, "github-map.json")
    with open(p, "w") as f:
        json.dump(m, f)
    return p


class StubDaemon:
    """Answers POST /api/broker/check, /api/broker/ask, /api/broker/stopped and /api/broker/confirm as the daemon does,
    with a verdict the test picks. A ran verdict carries a call id (as the daemon's does) unless the test's verdict says
    otherwise."""

    def __init__(self, verdict=None):
        self.token = secrets.token_urlsafe(24)
        self.seed = os.urandom(32)
        self.pub = C.ed25519_public(self.seed)
        self.port = free_port()
        self.bodies = []
        self.asks = {}
        self.gone_why = {}                               # ask id -> the refuse the broker closed it with
        self.stopped = []                                # what the broker marked stopped after a verdict
        self.confirms = []                               # what the broker asked about again before sending (J4 2)
        self.confirm = lambda body: {"ok": True}
        self.stop_answer = lambda body: {"ok": True}    # an int: answered with that HTTP status, no body (J5 9)
        self.n = 0
        self.verdict = verdict or (lambda body: {"verdict": "ran"})
        self.tamper = None                               # "mac" | "sig" | "status": answers that aren't the daemon's
        self.busy = 0                                    # this many calls carrying an input are answered 503 first
        self.lose = 0                                    # this many calls carrying an input get no answer back
        self.lose_asks = 0                               # this many ask polls get no answer back
        self.used_by = {}                                # ask id -> the request id of the poll that took its allow
        self.mine = []                                   # leaves told with mine (J20 generalist L1)
        self.holders = {}                                # ask id -> request ids told to wait on it (J22 L5)
        self.maps = []                                   # what the broker said of its pinned maps (J22 BX-M1)
        self.busied = 0
        stub = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n)
                nonce = self.headers.get("X-TP-Nonce", "")
                path = self.path[len("/api/"):]
                want = hmac.new(stub.token.encode(), b"broker-ask\n%s\n%s\n" % (nonce.encode(), path.encode()) + raw,
                                hashlib.sha256).hexdigest()
                if not hmac.compare_digest(want, self.headers.get("X-TP-Mac", "")) or \
                        self.headers.get("X-TP-Kind") != "broker" or \
                        path not in ("broker/check", "broker/ask", "broker/stopped", "broker/confirm", "broker/maps"):
                    self.send_response(401)
                    self.end_headers()
                    return
                j = json.loads(raw)
                if path == "broker/check" and stub.busy > 0 and "input" in j:
                    stub.busy -= 1                       # as the daemon does past its two large calls at once
                    stub.busied += 1
                    self.send_response(503)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if path == "broker/check":
                    stub.bodies.append(j)
                    if stub.lose > 0 and "input" in j:
                        stub.lose -= 1                   # judged, and the answer lost on the way back (J6 item 17)
                        self.close_connection = True
                        return
                    out = {"verdict": "refused", "line": "refused: the tool broker stopped it."} if j.get("refuse") \
                        else stub.verdict(j)
                    if out.get("verdict") == "ran" and "call" not in out:
                        stub.n += 1
                        out = dict(out, call="c%d" % stub.n)
                    if out.get("verdict") == "ask" and isinstance(out.get("ask"), str) and j.get("rid"):
                        stub.holders.setdefault(out["ask"], set()).add(j["rid"])
                elif path == "broker/maps":
                    stub.maps.append(j.get("maps"))      # the broker's pinned maps (J22 BX-M1)
                    out = {"ok": True}
                elif path == "broker/stopped":
                    stub.stopped.append(j)
                    out = stub.stop_answer(j)
                elif path == "broker/confirm":
                    stub.confirms.append(j)
                    out = stub.confirm(j)
                else:
                    st = stub.asks.get(j.get("id"), "waiting")
                    out = {}
                    held = stub.holders.get(j.get("id"))
                    if j.get("gone") and j.get("rid") and held:
                        # as the daemon does (J22 L5): this call lets go; closed only when no holder is left, and
                        # then closed whoever let go last (mine or not)
                        held.discard(j["rid"])
                        if not held and j.get("mine") and st in ("waiting", "approved"):
                            stub.mine.append(j)
                            j = dict(j, mine=False)
                    if j.get("gone") and held and st in ("waiting", "approved"):
                        if j.get("mine"):
                            stub.mine.append(j)
                        out = {"status": st, "others": len(held)}
                    elif j.get("gone") and j.get("mine"):
                        # as the daemon does (J20 generalist L1): only an allow this rid took is stopped
                        stub.mine.append(j)
                        if st == "used" and j.get("rid") and stub.used_by.get(j.get("id")) == j["rid"]:
                            stub.asks[j.get("id")] = "stopped"
                            out = {"status": "gone"}
                        else:
                            out = {"status": st}
                    elif j.get("gone"):
                        if st in ("waiting", "approved") and j.get("refuse"):
                            stub.gone_why[j.get("id")] = j["refuse"]
                        stub.asks[j.get("id")] = st = "gone"
                    if j.get("gone") and j.get("mine"):
                        pass
                    elif "others" in out:
                        pass
                    elif st == "used" and j.get("rid") and stub.used_by.get(j.get("id")) == j["rid"]:
                        st = "approved"                  # the poll that took it asks again (J6 item 17)
                        out = {"status": st}
                    else:
                        if st == "approved":
                            stub.asks[j.get("id")] = "used"
                            stub.used_by[j.get("id")] = j.get("rid")
                        out = {"status": st}
                    if stub.lose_asks > 0 and not j.get("gone"):
                        stub.lose_asks -= 1              # its answer lost on the way back
                        self.close_connection = True
                        return
                if isinstance(out, int):
                    self.send_response(out)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = json.dumps(out).encode()
                mac = hmac.new(stub.token.encode(), b"answer\n%s\n" % nonce.encode() + body, hashlib.sha256).hexdigest()
                sig = C.ed25519_sign(stub.seed, b"broker-answer\n%s\n%s\n" % (
                    nonce.encode(), hashlib.sha256(raw).hexdigest().encode()) + body).hex()
                if stub.tamper == "mac":
                    mac = "0" * 64
                if stub.tamper == "sig":
                    sig = C.ed25519_sign(os.urandom(32), b"x").hex()
                self.send_response(500 if stub.tamper == "status" else 200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-TP-Answer-Mac", mac)
                self.send_header("X-TP-Answer-Sig", sig)
                self.end_headers()
                self.wfile.write(body)

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), H)
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class Bench:
    """A broker's folders and config around the fake GitHub server and a daemon (stub or real)."""

    def __init__(self, daemon_port, token, answer_pub_hex, fake_mode="", login=True, secret=None, extra_map=None,
                 slack=False, unhide=BENCH_UNHIDE):
        self.dir = tempfile.mkdtemp(prefix="tpb-")
        os.chmod(self.dir, 0o700)
        self.token_file = os.path.join(self.dir, "broker.token")
        with open(self.token_file, "w") as f:
            f.write(token)
        os.chmod(self.token_file, 0o600)
        self.calls_log = os.path.join(self.dir, "fake-calls.jsonl")
        self.port = free_port()
        self.secret = secret or canary_github()
        self.config = {
            "address": "127.0.0.1:%d" % self.port,
            "state": os.path.join(self.dir, "state"), "store": os.path.join(self.dir, "store"),
            "daemon": {"port": daemon_port, "token_file": self.token_file, "answer_pub": answer_pub_hex},
            "call_timeout_s": 20, "ask_wait_s": 20,
            "upstreams": {"github": {
                "command": PYTHON, "args": ["-I", FAKE], "pin_files": [FAKE, FIXTURE],
                "login": "github", "token_env": "GITHUB_PERSONAL_ACCESS_TOKEN",
                "map": test_map(self.dir, extra_map, unhide),
                "env": {"FAKE_GITHUB_LOG": self.calls_log, "FAKE_MODE": fake_mode},
                # Amendment 6: pointed at a forwarder (the fake server makes no API call; the forwarder's own
                # tests send through one)
                "forward": {"service": "github", "port": free_port(), "to": "127.0.0.1:%d" % free_port()}}}}
        self.slack = None
        if slack:
            # the broker's own Slack connector, in front of the fake Slack Web API on the loopback
            from fake_slack_api import FakeSlack
            self.slack_secret = canary_slack()
            self.slack = FakeSlack(self.slack_secret, free_port())
            self.config["upstreams"]["slack"] = {
                "command": PYTHON, "args": ["-I", SLACK], "pin_files": [SLACK], "login": "slack",
                "token_env": "SLACK_BOT_TOKEN", "map": SLACK_MAP,
                # Amendment 6: the connector reaches the fake Slack only through the broker's forwarder
                "forward": {"service": "slack", "port": free_port(), "to": "127.0.0.1:%d" % self.slack.port}}
        self.config_path = os.path.join(self.dir, "broker.json")
        self.write_config()
        if login:
            from trigpoint_broker.store import Store
            Store(self.config["store"]).add("github", self.secret)
            if slack:
                Store(self.config["store"]).add("slack", self.slack_secret)

    def write_config(self):
        with open(self.config_path, "w") as f:
            json.dump(self.config, f)

    def loaded(self):
        from trigpoint_broker import config as CFG
        return CFG.load(self.config_path)

    def pin(self, names=None):
        from trigpoint_broker import cli
        import io
        import contextlib
        for name in names or sorted(self.config["upstreams"]):
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                rc = cli.main(["pin", name, "--yes", "--config", self.config_path])
            assert rc == 0, out.getvalue() + err.getvalue()

    def fake_calls(self):
        try:
            with open(self.calls_log) as f:
                return [json.loads(x) for x in f if x.strip()]
        except FileNotFoundError:
            return []

    def close(self):
        if self.slack is not None:
            self.slack.close()
        shutil.rmtree(self.dir, True)


class Agent:
    """The agent's side: an MCP client over streamable HTTP with a pass."""

    def __init__(self, port, bearer, host=None):
        self.port = port
        self.bearer = bearer
        self.host = host or "127.0.0.1:%d" % port
        self.n = 0

    def raw(self, body, headers=None, method="POST"):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        h = {"Host": self.host, "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self.bearer is not None:
            h["Authorization"] = "Bearer " + self.bearer
        h.update(headers or {})
        data = body if isinstance(body, bytes) else (json.dumps(body).encode() if body is not None else None)
        c.request(method, "/mcp", body=data, headers=h)
        r = c.getresponse()
        out = r.read()
        c.close()
        return r.status, out, r

    def rpc(self, method, params=None, **kw):
        self.n += 1
        st, out, r = self.raw({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params or {}}, **kw)
        if (r.getheader("Content-Type") or "").startswith("text/event-stream"):
            self.events = sse_events(out)
            last = [e for e in self.events if isinstance(e, dict) and "id" in e]
            return st, (last[-1] if last else None), out
        return st, (json.loads(out) if out else None), out

    def call(self, name, args):
        st, j, raw = self.rpc("tools/call", {"name": name, "arguments": args})
        return j, raw


def sse_events(raw):
    """The events of a text/event-stream body: each message's JSON, and each comment as {"comment": text}."""
    out = []
    for block in raw.decode().split("\n\n"):
        data = [ln[5:].lstrip() for ln in block.split("\n") if ln.startswith("data:")]
        if data:
            out.append(json.loads("\n".join(data)))
        out.extend({"comment": ln[1:].strip()} for ln in block.split("\n") if ln.startswith(":"))
    return out


def wait_for(fn, timeout=10, every=0.05):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(every)
    return fn()


def variants_of(secret):
    """What BL1 looks for: the token raw, base64 (std and url, at every alignment), URL-encoded, its first 12 past any
    fixed public prefix (proposed Amendment 2), and a shorter start."""
    from trigpoint_broker.backstop import forms as variants
    return variants(secret)


def b64(s):
    return base64.b64encode(s.encode()).decode()


def wait_ready(ready, thread, limit=900):
    """True once a serving thread says it is ready, however long a loaded machine takes, while the thread lives (J23
    generalist G-L2: a fixed 30 s wait failed under load); False only if it died first (or after `limit`, a hang)."""
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if ready.wait(1):
            return True
        if not thread.is_alive():
            return ready.is_set()
    return False


def firewall_hits(root, skip=("scratch", ".git", "__pycache__")):
    """[(file, line number)] where a word of the firewall's list (the file TP_FIREWALL_WORDS names, kept outside the
    repo: one word a line) appears in a file under root, NOTICE aside (the copyright holder is named there); None
    when the list isn't given. Never says which word."""
    path = os.environ.get("TP_FIREWALL_WORDS")
    if not path:
        return None
    with open(path, encoding="utf-8") as f:
        words = [w.strip() for w in f if w.strip()]
    out = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in skip]
        for name in files:
            p = os.path.join(d, name)
            if name == "NOTICE" or os.path.islink(p):
                continue
            try:
                with open(p, encoding="utf-8") as f:
                    lines = f.read().split("\n")
            except (UnicodeDecodeError, OSError):
                continue
            for k, line in enumerate(lines, 1):
                if any(w in line for w in words):
                    out.append((os.path.relpath(p, root), k))
    return out
