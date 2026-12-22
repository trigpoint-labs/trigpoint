# SPDX-License-Identifier: Apache-2.0
"""The broker's core: its upstream servers and their pins, and what happens to each tool call.

Every call the agent makes is asked of the daemon, once, with the call's exact input and the destinations its tool map
names; the daemon's verdict decides it:
  ran      the call goes to the upstream, and its answer comes back (with every held login removed);
  ask      the broker waits for the owner's answer, as the daemon's hook does, and runs the call once if allowed;
  refused, paused   an error result carrying the daemon's line.
A call the broker stops itself (a pin that doesn't match, a mapped destination missing or not plain, an input the
tool's pinned schema doesn't take, a server not running, a tool name it doesn't serve) is told to the daemon too,
which records it as refused, so every call is on the record (a row, or its run's count of the same refused call
again). If the daemon can't judge a call, it doesn't go out.

Each check carries a request id: one whose answer is lost is asked again with it, and the daemon answers as it did
(J6 item 17). A call let run is held to the agent's pass and connection too: a pass revoked, or the agent gone, before
it is sent stops it (J6 items 10, 16); one held past the ran path's window is confirmed with the daemon outside its
server's write lock (J6 item 15).
A call is checked again right before it is sent, after the daemon's answer and before each look at the owner's answer:
if its server's pin stopped matching meanwhile (the server said its list changed), or the server was restarted (a
re-pin, a changed login, a crash), it isn't sent. An ask is then closed, saying why; a call the daemon let run, or an
ask the owner allowed, is marked stopped by the id the daemon gave it: one row naming it, never a second judgement.
A call the map says doesn't name where it acts is asked about as the daemon's "couldn't judge" mark, never as the
fields its server ignores. What a server says (its answers, its errors, its tool list, why it didn't start) is
scrubbed of its own login and every held one before it is passed on, written or shown."""
import collections
import contextlib
import json
import os
import re
import sys
import threading
import time

from . import fsutil
from .daemon_link import AnswerLost, DaemonBusy, DaemonDown, DaemonLink, NoSuchCall, read_answer_pub, read_token
from .maps import UNNAMED, DestRefused, MapError, ToolMap, extra_fields
from .upstream import J10_LAUNCH_KEYS, LAUNCH_KEYS, launch_sha256, stand_in
from .passes import PassBook
from .backstop import Backstop, Withheld
from .bounds import SCRUB_BYTES_PER_CHAR, SCRUB_BYTES_PER_VALUE, weigh
from .forwarder import Forwarder
from .ghapp import SHAPE as APP_SHAPE, AppLogin, is_app
from .store import Store, StoreError
from .upstream import ListMoved, NotSent, StartError, Unwritable, Upstream, UpstreamError, strict_problem, \
    tools_sha256

SEP = "__"
EVENTS_MAX = 8 << 20            # events.jsonl past this moves to events.jsonl.1 (one kept), and starts again
SETTLE_S = 5                    # how long a call waits for a re-check of a server's changed tool list to finish
BUSY_WAIT_S = 30                # how long a large call waits for the daemon to take it, past two at once (J3 item 3)
CHECKING_LINE = "%s said its tool list changed and the broker is still reading it again, so the call wasn't sent: " \
    "make it again in a moment."
BROKER_SERVER = "trigpoint"     # the broker's own server name in the harness; a tool list never names it
PASSING = ("busy", "checking", "down", "full")  # what the broker refuses a call for that passes of itself (J4 item 8; a
# server down restarts in seconds: J14 low)
DAEMON_DOWN_LINE = "refused: the daemon that holds the tool list couldn't judge this call, so it doesn't go out."


def server_uid(conf):
    """The uid a server runs as: its own user's, or the broker's own with none (the bench)."""
    import pwd
    try:
        return pwd.getpwnam(conf["user"]).pw_uid if conf.get("user") else os.geteuid()
    except KeyError:
        return None                                      # no such user: its forwarder serves no one


def _hostport(s):
    host, _, port = s.rpartition(":")
    return host, int(port)


class Unconfirmed(Exception):
    """A call held past the ran path's short window that the daemon, asked again, no longer lets run (or can't say)."""

    def __init__(self, line):
        Exception.__init__(self, line)
        self.line = line


class Held(Exception):
    """A call let run that the broker no longer sends, found right before it is written: (code, line) as for
    _stopped (the agent's pass revoked, the agent gone: J6 items 10, 16)."""

    def __init__(self, code, line):
        Exception.__init__(self, line)
        self.code, self.line = code, line


class Stale(Exception):
    """The daemon's confirm of a held call is older than the ran path's window by the time the call can be written
    (it waited behind another write): confirmed again, outside the server's write lock (J6 item 15)."""


class RpcError(Exception):
    def __init__(self, code, message):
        Exception.__init__(self, message)
        self.code = code
        self.message = message


# the broker's command by its full path (nothing puts it on PATH: J10 low FR-L2), as DEPLOY installs it
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "trigpoint-broker")


TOLD = {"pin": "it isn't the one pinned", "down": "it isn't running", "ok": None}


def text_result(line, error=True):
    return {"content": [{"type": "text", "text": line}], "isError": error}


def pin_of(observed):
    return {k: observed[k] for k in ("binary", "files", "tools_sha256", "map_sha256", "launch_sha256", "launch_keys")}


# a server's own words never reach the agent in the broker's lines (J14 item 8): a tool's name is said only if it
# looks like one, the rest counted
TOOL_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
NAMES_TOLD = 8


def names_told(names):
    """How many, and those of the names that look like a tool's (a few): what the agent is told of a server's names."""
    ok = [n for n in names if isinstance(n, str) and TOOL_NAME.match(n)][:NAMES_TOLD]
    if not ok:
        return "%d" % len(names)
    more = len(names) - len(ok)
    return "%d: %s%s" % (len(names), ", ".join(ok), " and %d not named here" % more if more else "")


def pin_differences(pin, observed, told=False):
    """What differs between the owner's pin and what the broker sees, in words; [] when it holds. told: in the words
    the agent is told, with nothing of the server's own (its tools' names only if they look like names, J14 item 8);
    else in full, for the journal and status."""
    if not pin:
        return ["it isn't pinned yet"]
    if not isinstance(pin, dict):
        # an entry that isn't an object (a hand edit, a bad copy): never pinned, said plainly (J10 low GEN-L3)
        return ["its entry in pins.json isn't one the broker can read"]
    out = []
    from .upstream import tools_sha256 as _tools_hash
    try:
        own = _tools_hash(pin["tools"]) if "tools" in pin else pin.get("tools_sha256")
    except (TypeError, ValueError, AttributeError):
        own = None
    if own != pin.get("tools_sha256"):
        # the list the agent is shown is the pin's own: held to the pin's own hash of it, so a tool added to pins.json
        # by hand is never served as pinned (J18 generalist L3)
        out.append("its entry in pins.json doesn't match its own tool list's hash (edited by hand?): pin it again")
    if pin.get("binary") != observed.get("binary"):
        out.append("its program changed (sha256 %s, pinned %s)" % (str(observed.get("binary"))[:16],
                                                                   str(pin.get("binary"))[:16]))
    if (pin.get("files") or {}) != (observed.get("files") or {}):
        out.append("a file it runs changed")
    if pin.get("map_sha256") != observed.get("map_sha256"):
        out.append("its tool map changed")
    if pin.get("launch_sha256") != observed.get("launch_sha256"):
        changed = "its entry in the broker's config changed (command, args, env, user, home, login, account, ...)"
        upgrade = ("its pin was made by an older broker, which held fewer keys of its config entry (an upgrade, not "
                   "a change to the config): pin it again")
        if not pin.get("launch_sha256"):
            out.append("its pin doesn't cover its entry in the broker's config (a pin made before J10): pin it again")
        elif pin.get("launch_keys") is None:
            # a J10 pin (its own keys) or a J11 one (these keys, not written down): the J10 hash of the entry as it
            # is now tells an upgrade from a change (J13 fix reviewer L2)
            out.append(upgrade if pin.get("launch_sha256") == observed.get("launch_sha256_j10") else changed)
        elif pin.get("launch_keys") != observed.get("launch_keys"):
            out.append(upgrade)                          # the same entry, hashed over other keys (J12 low L3)
        else:
            out.append(changed)
    if pin.get("tools_sha256") != observed.get("tools_sha256"):
        old = {t.get("name"): t for t in pin.get("tools") or []}
        new = {t.get("name"): t for t in observed.get("tools") or []}
        added = sorted(set(new) - set(old))
        gone = sorted(set(old) - set(new))
        changed = sorted(n for n in set(old) & set(new) if json.dumps(old[n], sort_keys=True) !=
                         json.dumps(new[n], sort_keys=True))
        bits = []
        for what, names in (("new tools", added), ("tools gone", gone), ("tools changed", changed)):
            if names:
                bits.append("%s: %s" % (what, names_told(names) if told else ", ".join(map(str, names))[:300]))
        out.append("its tool list changed (%s)" % ("; ".join(bits) or "in order or form"))
    return out


SCRUB_BUDGET_MB = 1024         # estimated memory all scrubs at once may take (the unit's MemoryMax is 2G)
SCRUB_MB_PER_MB = SCRUB_BYTES_PER_CHAR  # what the backstop's scrub of a MB of text takes at most (bounds.py)
SCRUB_ALONE_MB = 1536          # the most one scrub may take of the unit's 2 GB: an answer weighing more is withheld
                               # before it is scrubbed
SCRUB_SMALL = 64 << 10         # an answer under this never waits for room (J27 F-L3)
REQUEST_BUDGET_MB = 256        # what requests being read and handled at once may hold (J29 BX-M1)
REQUEST_BYTES_PER_BYTE = 8     # a request's body is held about this many times over while it is handled
REQUEST_MAX_VALUES = 65536     # values a request may hold (each string, key, number and container), and
REQUEST_SMALL = 64 << 10       # a request under this weight never waits for room


def answer_size(obj):
    """An answer's weight, in characters of text that weigh as much to scrub: its strings' and keys' characters, and
    SCRUB_BYTES_PER_VALUE / SCRUB_BYTES_PER_CHAR for each value, JSON in its strings counted in (redact.weigh: J29
    BX-M1, BX-L1). Not its characters alone: a MB of empty objects weighs as 45 MB of text."""
    chars, values = weigh(obj)
    return chars + values * SCRUB_BYTES_PER_VALUE // SCRUB_BYTES_PER_CHAR


def request_weight(nbytes, values):
    """What reading and handling a request of nbytes holding values takes, in bytes."""
    return nbytes * REQUEST_BYTES_PER_BYTE + values * SCRUB_BYTES_PER_VALUE


class ScrubRoom:
    """A size-weighted budget on scrubs at once: each holds SCRUB_MB_PER_MB of its answer's MB (16 MB at least); one
    larger than the whole budget runs alone; one that doesn't fit waits for room (J26 box BX-L1). First come first
    served: a waiting answer is never passed by a later one (J27 F-L3). An answer under SCRUB_SMALL (a few MB to scrub
    at most) never waits and takes none of the budget (J28 G-L1), so the answer at the head of the queue waits only
    for the larger scrubs that started before it."""

    def __init__(self, budget_mb=SCRUB_BUDGET_MB, per=SCRUB_MB_PER_MB, small=SCRUB_SMALL):
        self.budget = max(1, int(budget_mb)) << 20
        self.per, self.small = per, small
        self.used = 0
        self.peak = 0
        self._cv = threading.Condition()
        self._queue = collections.deque()

    @contextlib.contextmanager
    def hold(self, size):
        w = 0 if size < self.small else min(self.budget, max(16 << 20, size * self.per))
        with self._cv:
            if w:
                me = object()
                self._queue.append(me)
                try:
                    while self._queue[0] is not me or (self.used and self.used + w > self.budget):
                        self._cv.wait()
                finally:
                    self._queue.remove(me)
                    self._cv.notify_all()
            self.used += w
            self.peak = max(self.peak, self.used)
        try:
            yield
        finally:
            with self._cv:
                self.used -= w
                self._cv.notify_all()


class Broker:
    ASK_POLL_S = 3

    def __init__(self, config, clock=time.time):
        self.c = config
        self.clock = clock
        self.state_dir = fsutil.private_dir(config["state"])
        self.store = Store(config["store"])
        self.passes = PassBook(self.state_dir, clock)
        self.redactor = Backstop()                       # the exact-match backstop (backstop.py, Amendment 6)
        self.scrub_room = ScrubRoom()
        # requests are weighed before they are read and wait for room as answers do (J29 BX-M1): a request's weight is
        # in bytes already (request_weight), so per is 1
        self.request_room = ScrubRoom(REQUEST_BUDGET_MB, per=1, small=REQUEST_SMALL)
        self.address = config["address"]
        self.call_timeout = config.get("call_timeout_s", 120)
        self.ask_wait = config.get("ask_wait_s", 600)
        self.keepalive_s = config.get("keepalive_s", 15)     # a waiting call's keep-alive, every this many seconds
        self.header_timeout_s = config.get("header_timeout_s", 10)   # a request's headers arrive within this
        self.stream_after_s = 1.0                            # a call not answered by then is answered as a stream
        self.busy_wait = BUSY_WAIT_S
        d = config["daemon"]
        token = read_token(d["token_file"])
        self.redactor.hold("broker.token", token)
        self.link = DaemonLink(d["port"], token, read_answer_pub(d["answer_pub"]))
        self.pins_path = os.path.join(self.state_dir, "pins.json")
        self.observed_path = os.path.join(self.state_dir, "observed.json")
        self.events_path = os.path.join(self.state_dir, "events.jsonl")
        self.status_path = os.path.join(self.state_dir, "status.json")
        # calls let run (or that may have been) and not sent, still to be told to the daemon: kept here as well as in
        # memory, so a broker that stops or crashes tells them once it starts again (J7 item 9)
        self.held_path = os.path.join(self.state_dir, "held.json")
        self._held = {}
        self._held_mu = threading.Lock()
        self._waiters = {}                               # ask id -> calls of this broker waiting on it (shared asks)
        self._waiters_mu = threading.Lock()
        self._telling = {}                               # what the one teller thread still has to tell the daemon
        self._tell_mu = threading.Lock()
        self._tell_wake = threading.Event()
        self._teller = None
        self.ups = {}                                    # name -> {"state", "why", "up", "observed", "map", ...}
        self._mu = threading.RLock()
        self._stop = False
        self._pins_seen = None
        self._pins_held = {}                             # the pins the running servers were started on
        self._login_seen = {}
        self.started = int(clock())
        self.events_max = EVENTS_MAX
        self._ev_mu = threading.Lock()
        # one forwarder a server that names one (forward): where its login is added, as this user (Amendment 6)
        self.forwarders = {}
        self.forwarder_log = os.path.join(self.state_dir, "forwarder.jsonl")
        self._fwd_seen = {}                              # (service, who) -> this minute's refusals (review M3)
        self._fwd_mu = threading.Lock()
        self._fwd_wake = threading.Event()
        proxy = config.get("egress_proxy")
        for name, conf in sorted(config["upstreams"].items()):
            f = conf.get("forward")
            if f:
                to = f.get("to")
                self.forwarders[name] = Forwarder(
                    f["service"], f["port"], server_uid(conf), log=lambda line: self.event("forwarder", _path=self.forwarder_log, said=line),
                    on_refused=self._forward_refused, proxy=_hostport(proxy) if proxy else None,
                    to=_hostport(to) if to else None, mark=f.get("mark"))

    # ------------------------------------------------------------------ records the broker keeps
    def event(self, what, /, _path=None, **data):
        """A row of the broker's own events.jsonl (no call's arguments or results; every held login removed).
        `what` is positional only, so a row may carry a field named `kind` (a fault's kind). _path: another file
        of the same kind (forwarder.jsonl: the forwarders' request lines, apart, so they never rotate the owner's
        events away: review M3)."""
        path = _path or self.events_path
        row = dict({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": what}, **data)
        line = json.dumps(row, sort_keys=True)
        line, _ = self.redactor.scrub_str(line)
        with self._ev_mu:
            try:
                if os.path.getsize(path) + len(line) > self.events_max:
                    os.replace(path, path + ".1")     # bounded: one older file kept
            except OSError:
                pass
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "a") as f:
                    f.write(line + "\n")
            except OSError:
                pass

    def say(self, key, line):
        """A line for the owner on stderr, which a service's journal keeps: said once for each thing it says (key),
        again only when what it says changes. Never a login or a pass: scrubbed like every line the broker writes."""
        said = self.__dict__.setdefault("_said", {})
        if said.get(key) == line:
            return
        said[key] = line
        # a server's own words (a tool's name, why it didn't start) can hold a newline: shown, never a second line
        # in the journal (J9 low GEN-L5)
        out, _ = self.redactor.scrub_str("trigpoint-broker: " + fsutil.shown(line).replace("\n", "\\n"))
        try:
            print(out, file=sys.stderr, flush=True)
        except (OSError, ValueError):
            pass

    def clean(self, obj, token=None):
        """What a server said, scrubbed of its own login (token) and every held one, before it is kept or shown."""
        size = answer_size(obj)
        if size * SCRUB_MB_PER_MB > SCRUB_ALONE_MB << 20:
            return "(something too large to keep)"      # a tool list as an answer is: weighed first (J29 BX-L1)
        try:
            with self.scrub_room.hold(size):
                return self.redactor.scrub(obj, also=(token,) if token else (), _count=False)[0]
        except (RecursionError, Withheld):
            # nested past what is read, or a login's pieces chained across it (the redactor's C.): kept as nothing
            return "(something nested too deep, or holding a login, to keep)"

    def write_status(self):
        # snapshot and write under one hold of the lock, so an older snapshot never lands after a newer one (J24 fix
        # reviewer F-L3: status read ok while the pin no longer held); a broker that has stopped writes none, so its
        # watch thread never writes over the status of the broker started after it (J28 F-L4)
        with self._mu:
            if getattr(self, "_stop", False):
                return
            ups = {n: dict(zip(("state", "why"), self._shown_state(u)),
                           binary=(u.get("observed") or {}).get("binary"),
                           tools=len((u.get("observed") or {}).get("tools") or []),
                           withheld=bool(u.get("withheld"))) for n, u in self.ups.items()}
            try:
                fsutil.write_json(self.status_path, {"pid": os.getpid(), "started": self.started,
                                                     "address": self.address, "upstreams": ups,
                                                     "redacted": self.redactor.count, "written": int(self.clock())})
            except OSError:
                pass

    @staticmethod
    def _shown_state(u):
        """(state, why) as status shows it: never ok while a call to the server would be refused (J2 item 2)."""
        up = u.get("up")
        if u.get("state") == "ok" and (up is None or not up.alive):
            return "down", "it stopped"
        if u.get("state") == "ok" and up.list_gen != u.get("gen"):
            return "checking", "its tool list changed and is being read again"
        return u.get("state"), u.get("why")

    def pins(self):
        """The owner's pins, {server: pin}. A pins file that can't be read (not JSON, not an object, not private) is
        no pin for any server: every call is refused as a pin that doesn't match, on the record (a row, reason pin),
        never a fault with no row, and the journal says so once (J20 generalist L2)."""
        try:
            got = fsutil.read_json(self.pins_path, {})
            if got is not None and not isinstance(got, dict):
                raise ValueError("it isn't a JSON object")
        except (OSError, ValueError, RecursionError, fsutil.NotPrivate) as e:
            self._pins_problem = "%s (%s)" % (type(e).__name__, str(e)[:120])
            self.say("pins-unreadable", "the pins file %s can't be read (%s): every call is refused until the owner "
                     "pins each server again: %s pin NAME" % (self.pins_path, self._pins_problem, BIN))
            return {}
        if self.__dict__.get("_pins_problem"):
            self.say("pins-unreadable", "the pins file can be read again.")
        self._pins_problem = None
        return got or {}

    # ------------------------------------------------------------------ what is still to be told to the daemon
    HELD_MAX = 4096

    def _hold(self, key, rec):
        """Note a call the daemon must still be told of, should the broker stop before it is (J7 item 9): rec holds
        ref ({"call": id} or {"ask": id}) and code for broker/stopped, close (an ask's id to close as gone, with
        refuse), server, tool, and at (the wall clock: the daemon keeps an id fifteen minutes)."""
        with self._held_mu:
            if key not in self._held and len(self._held) >= self.HELD_MAX:
                return False                             # no room: the caller doesn't go on without its note
            self._held[key] = dict(rec, at=int(self.clock()))
            self._write_held()
            return True

    def _unhold(self, key):
        """Take a note off; False when the file it is kept in couldn't be written (the note is still there, on
        disk, for a broker that starts again: J15 low L4)."""
        with self._held_mu:
            if self._held.pop(key, None) is not None:
                return self._write_held()
            return True

    def _drop_siblings(self, ask_id, keep):
        """The notes of the other calls waiting on one ask (identical calls of one session share it), taken off
        when this call took its allow: they never run it, so none is ever closed or marked stopped for it after a
        restart (J15 item 2)."""
        if not isinstance(ask_id, str):
            return
        with self._held_mu:
            gone = [k for k, r in self._held.items() if k != keep and k.startswith("call:") and
                    isinstance(r, dict) and r.get("close") == ask_id]
            for k in gone:
                self._held.pop(k, None)
            if gone:
                self._write_held()

    def _write_held(self):
        try:
            # not flushed to the disk on each call (it is written twice for each call): it outlives the broker's
            # process, which is what it is for, not the machine's power
            fsutil.write_json(self.held_path, self._held, sync=False)
            return True
        except OSError as e:
            self.event("held-unwritten", kind=type(e).__name__)
            return False

    def resume_held(self):
        """At start: what a broker that stopped or crashed hadn't yet told the daemon (a call let run and not sent, an
        ask it waited on, a stop or a close it was still trying) is told now, tried as before for what is left of the
        fifteen minutes (J7 item 9). A call still in flight when it stopped was never written to its server: the
        note is taken off right before the write, so a call that may have run is never said not to have."""
        try:
            got = fsutil.read_json(self.held_path, {}) or {}
        except (OSError, ValueError, fsutil.NotPrivate) as e:
            self.event("held-unreadable", kind=type(e).__name__)
            return 0
        now = int(self.clock())
        n = 0
        for key, rec in sorted(got.items())[:self.HELD_MAX] if isinstance(got, dict) else []:
            if not isinstance(rec, dict) or not isinstance(rec.get("at"), int) or not isinstance(key, str):
                continue
            left = self.CLOSE_LATER_S - (now - rec["at"])
            if left <= 0 or left > self.CLOSE_LATER_S + 60:
                continue                                 # past the time the daemon keeps it (or a clock set back)
            if key.startswith("call:"):
                # in flight when the broker stopped: never written to its server
                rec = dict(rec, code="restart")
                if isinstance(rec.get("close"), str):
                    # by the call's own request id: the daemon marks an ask stopped only for the call that took
                    # its allow, never for another that shared it (J15 item 2)
                    rec["ref"] = dict({"ask": rec["close"]}, **({"rid": rec["rid"]} if isinstance(rec.get("rid"), str)
                                                                 else {}))
                    rec["refuse"] = "restart"
            with self._held_mu:
                self._held[key] = rec
            self._tell_later(key, rec, left, first=0)
            n += 1
        with self._held_mu:
            self._write_held()
        if n:
            self.event("held-resumed", count=n)
        return n

    def _tell_later(self, key, rec, seconds, first=None):
        """Close rec's ask as gone (close, with the call's rid), then mark rec's call stopped (ref, code), tried with a
        growing wait while the daemon doesn't answer, for up to `seconds`; the note is taken off when done. One thread
        tells them all, each in turn (J8 low FR-L5: never a thread for each)."""
        now = time.monotonic()
        with self._tell_mu:
            self._telling[key] = {"rec": rec, "end": now + seconds, "n": 0,
                                  "next": now + (first if first is not None else self.ASK_POLL_S),
                                  "closed": not isinstance(rec.get("close"), str)}
            if self._teller is None or not self._teller.is_alive():
                self._teller = threading.Thread(target=self._tell_loop, daemon=True, name="tell-later")
                self._teller.start()
            self._tell_wake.set()

    def _tell_loop(self):
        while not self._stop:
            with self._tell_mu:
                if not self._telling:
                    self._teller = None
                    return
                now = time.monotonic()
                due = [(k, t) for k, t in self._telling.items() if t["next"] <= now]
                wait = min(t["next"] for t in self._telling.values()) - now
            if not due:
                self._tell_wake.wait(max(0.01, min(wait, 1.0)))
                self._tell_wake.clear()
                continue
            for key, t in due:
                self._tell_one(key, t)

    def _tell_one(self, key, t):
        rec = t["rec"]
        server, tool = rec.get("server", "-"), rec.get("tool", "-")

        def done():
            with self._tell_mu:
                self._telling.pop(key, None)
            self._unhold(key)
        if time.monotonic() >= t["end"]:
            self.event("forwarder-refused-unrecorded" if isinstance(rec.get("fwd"), str) else
                       "stopped-unrecorded" if isinstance(rec.get("ref"), dict) else "ask-gone-unrecorded",
                       server=server, tool=tool, why="the daemon didn't take it while the broker tried to tell it")
            return done()
        try:
            if isinstance(rec.get("fwd"), str):
                # a forwarder's refusals the daemon couldn't take then (outside review M6 b)
                self.link.check(BROKER_SERVER, "forwarder-" + rec["fwd"], None, None, refuse="forwarder",
                                count=rec.get("count"))
                self.event("forwarder-refused-recorded", service=rec["fwd"], count=rec.get("count"),
                           why="told once the daemon answered again")
                return done()
            if not t["closed"] and not rec.get("mine"):
                with self._waiters_mu:
                    waiting = self._waiters.get(rec["close"], 0)
                if waiting:
                    # an identical call made again waits on this ask now (the daemon shares it): it is that call's,
                    # closed by it if it stops waiting; this close waits until none does (J15 generalist L2), a
                    # resumed call: note's as a close: note's (J19 generalist L2), and its stop with it
                    t["next"] = time.monotonic() + self.ASK_POLL_S
                    return
            if not t["closed"]:
                self.link.ask(rec["close"], gone=True, refuse=rec.get("refuse"), rid=rec.get("rid"),
                              mine=rec.get("mine") is True)
                t["closed"] = True
                self.event("ask-gone", why="closed once the daemon answered again")
            if isinstance(rec.get("ref"), dict):
                got = self.link.stopped(rec["ref"], rec.get("code") or "unconfirmed")
                if isinstance(got.get("ask"), str) and isinstance(rec["ref"].get("call"), str):
                    # the check was judged an ask, its answer lost: this call lets go of it (J22 L5)
                    self.link.ask(got["ask"], gone=True, rid=rec["ref"]["call"])
                    self.event("ask-gone", why="asked, its answer lost; let go once the daemon answered again")
                elif got.get("judged"):
                    self.event("judged-before", server=server, tool=tool, verdict=got["judged"])
                else:
                    self.event("stopped-recorded", server=server, tool=tool, why="told once the daemon answered again")
            return done()
        except NoSuchCall:
            self.event("stopped-unrecorded", server=server, tool=tool, why="the daemon holds no such call")
            return done()
        except DaemonDown:
            t["next"] = time.monotonic() + min(self.ASK_POLL_S * (2 ** t["n"]), 30)
            t["n"] += 1

    # ------------------------------------------------------------------ upstreams
    def _hold_minted(self, name, token):
        """A GitHub App token just minted: held by the backstop, with the one before it (still good a few minutes)."""
        held = self.__dict__.setdefault("_minted", {}).setdefault(name, [])
        label = "minted:%s:%d" % (name, time.monotonic_ns())
        self.redactor.hold(label, token)
        held.append(label)
        while len(held) > 2:
            self.redactor.drop(held.pop(0))

    REFUSED_WINDOW_S = 60          # a caller's refusals at one forwarder: one event and one report a minute, counted
    REFUSED_KEYS = 256             # callers kept apart in a minute; past them, the rest are counted together

    def _forward_refused(self, service, who):
        """A connection to a forwarder from anyone but its server's own user (the agent's, say), refused there
        before anything was read (BL12). Collapsed (review M3): a caller's first refusal in a minute is an event in
        events.jsonl, written here before this returns, and a refused row on the daemon's record; the minute's
        further refusals from it are counted, and when the minute ends the count is one more event and one more
        report to the daemon, carrying the count (D5). A report the daemon can't take then is kept as a note and
        told when it answers again, or by the broker started next (outside review M6). A flood costs a dictionary
        update per connection, and never more than two events and two reports a minute per caller."""
        now = time.monotonic()
        with self._fwd_mu:
            key = (service, who)
            if key not in self._fwd_seen and len(self._fwd_seen) >= self.REFUSED_KEYS:
                key = (service, "other callers")
            r = self._fwd_seen.get(key)
            if r is not None:
                r["more"] += 1
                return
            self._fwd_seen[key] = {"since": now, "more": 0, "told": False}
            # under the lock, before the teller can run: a stop right after it never loses the trace (M6 c)
            self.event("forwarder-refused", service=key[0], who=key[1])
        self._fwd_wake.set()
        if not self.__dict__.get("_fwd_teller"):
            with self._fwd_mu:
                if not self.__dict__.get("_fwd_teller"):
                    self._fwd_teller = threading.Thread(target=self._tell_forward_refused, daemon=True,
                                                        name="fwd-refused")
                    self._fwd_teller.start()

    def _fwd_take(self, everything=False):
        """(first, ended): the refusals not yet reported, and the counts of the minutes that ended (every minute, with
        everything: the broker is stopping)."""
        now = time.monotonic()
        first, ended = [], []
        with self._fwd_mu:
            for key, r in list(self._fwd_seen.items()):
                if not r["told"]:
                    r["told"] = True
                    first.append(key)
                if everything or now - r["since"] >= self.REFUSED_WINDOW_S:
                    del self._fwd_seen[key]
                    if r["more"]:
                        ended.append((key, r["more"]))
        for (service, who), n in ended:
            self.event("forwarder-refused-again", service=service, who=who, count=n, within_s=self.REFUSED_WINDOW_S)
        return first, ended

    def _tell_forward_refused(self):
        while not self._stop:
            self._fwd_wake.wait(1)
            self._fwd_wake.clear()
            first, ended = self._fwd_take()
            for (service, who) in first:
                self._fwd_report(service, who, 1)
            for (service, who), n in ended:
                self._fwd_report(service, who, n)

    def _fwd_report(self, service, who, count, now=True):
        """One report to the daemon of a forwarder's refusals (count of them: the first, or a minute's repeats). Not
        taken (the daemon away), or not tried (now False: the broker is stopping), it is kept as a note, told when the
        daemon answers again, or by the broker started next, within CLOSE_LATER_S, as a stopped call is (M6 b)."""
        if now:
            try:
                self.link.check(BROKER_SERVER, "forwarder-" + service, None, None, refuse="forwarder", count=count)
                return
            except DaemonDown as e:
                self.event("daemon-down", server="-", tool="forwarder-" + service, why=str(e))
        key = "fwd:%s:%d" % (service, time.monotonic_ns())
        rec = {"fwd": service, "count": count, "server": BROKER_SERVER, "tool": "forwarder-" + service}
        if not self._hold(key, rec):
            self.event("forwarder-refused-unrecorded", service=service, who=who, count=count,
                       why="no room for its note")
        elif now:
            self._tell_later(key, rec, self.CLOSE_LATER_S)

    def _fwd_flush(self):
        """At stop, once the forwarders refuse no more: what wasn't reported yet is kept as notes, for the broker
        started next to tell (M6 c); no call to the daemon here, so a daemon that doesn't answer never holds a stop."""
        first, ended = self._fwd_take(everything=True)
        for (service, who) in first:
            self._fwd_report(service, who, 1, now=False)
        for (service, who), n in ended:
            self._fwd_report(service, who, n, now=False)

    def start_all(self):
        for f in self.forwarders.values():
            f.start()
        self._pins_seen = fsutil.mtime(self.pins_path)
        self._pins_held = self.pins()
        for name in sorted(self.c["upstreams"]):
            self.start_upstream(name)
        self.write_status()
        self.report_maps()

    MAPS_RETRY_S = 5

    def maps_report(self):
        """What the daemon is told of each server's pin (J22 BX-M1): the pinned map's sha256 (None with no pin) and
        whether the pin matches now (a server whose pin doesn't match has every call refused until the owner pins
        again)."""
        pins = self.__dict__.get("_pins_held") or {}
        out = {}
        with self._mu:
            for name, u in sorted(self.ups.items()):
                p = pins.get(name) if isinstance(pins, dict) else None
                sha = p.get("map_sha256") if isinstance(p, dict) else None
                sha = sha if isinstance(sha, str) else None
                out[name] = {"sha256": sha, "holds": sha is not None and u.get("state") != "pin"}
        return out

    def report_maps(self):
        """Tell the daemon the pinned maps when the broker starts, after each pin, and whenever what it would say
        changes; one it didn't take is told again every MAPS_RETRY_S seconds (J22 BX-M1: the daemon's status says
        what its judge does with the map the broker pins now, never what it did before)."""
        rep = self.maps_report()
        now = time.monotonic()
        if rep == self.__dict__.get("_maps_told") or now < self.__dict__.get("_maps_next", 0):
            return False
        try:
            self.link.maps(rep)
        except DaemonDown:
            self._maps_next = now + self.MAPS_RETRY_S
            return False
        self._maps_told, self._maps_next = rep, 0
        return True

    def start_upstream(self, name):
        """(Re)start one server. Its map is read first, the new record swapped in, then the old server stopped (its
        answers from then on are dropped), then the new one started."""
        conf = self.c["upstreams"][name]
        u = {"state": "down", "why": "it is starting", "told": "it is starting", "up": None, "observed": None,
             "map": None, "gen": None,
             "starting": True}
        try:
            return self._start(name, conf, u)
        finally:
            u["starting"] = False

    def _start(self, name, conf, u):
        map_problem = None
        if conf.get("login"):
            # the login as the watch saw it: noted before anything else, so a server that can't start (its map can't
            # be read) isn't started again every second as if its login had moved (J14 low)
            self._login_seen[name] = self.store.stamp(conf["login"])
        try:
            u["map"] = ToolMap.load(conf["map"])
            if u["map"].server != name:
                raise MapError("the map is %s's, not %s's" % (u["map"].server, name))
        except (OSError, MapError) as e:
            u["map"] = None
            u["state"], u["why"], u["told"] = "pin", "its tool map can't be read (%s)" % e, "its tool map can't be read"
            map_problem = True
        with self._mu:
            old = self.ups.get(name)
            self.ups[name] = u
        if old and old.get("up"):
            old["up"].stop("the server restarted")
        if map_problem:
            self.event("map-unreadable", server=name)
            return u
        token = None
        if conf.get("login"):
            self._login_seen[name] = self.store.stamp(conf["login"])
            try:
                token = self.store.open(conf["login"])
            except (StoreError, fsutil.NotPrivate, OSError) as e:
                u["why"], u["told"] = "its login can't be opened (%s)" % e, "its login can't be opened"
                u["no_login"] = True
                self.event("login-unreadable", server=name)
                return u
            if token is None:
                u["why"] = "no login is held for it (%s login add %s)" % (BIN, conf["login"])
                u["told"] = "no login is held for it"
                u["no_login"] = True                     # unavailable until the owner adds one: never "passes"
                return u
        app = None
        if is_app(token):
            # a GitHub App: installation tokens of an hour, minted here and added by the forwarder (ghapp.py)
            fwd = self.forwarders.get(name)
            if fwd is None:
                u["why"] = u["told"] = "its login is a GitHub App, which needs a forwarder (forward in the config)"
                u["no_login"] = True
                return u
            app = AppLogin(token, fwd.fetch, on_new=lambda t, n=name: self._hold_minted(n, t))
        # a server with a user of its own gets the home its config names, never a folder in the broker's state (J5 4)
        home = None if conf.get("user") else fsutil.private_dir(os.path.join(self.state_dir, "home-" + name))
        # the login is held by the redactor (under the child's own label) before the child starts, until it is gone
        up = Upstream(name, conf, token, self.redactor, os.path.join(self.state_dir, "upstream-%s.log" % name),
                      self._list_changed, home, self.forwarders.get(name))
        if app is not None:
            up.stand_in, up.login = stand_in(APP_SHAPE), app
        # the login goes only to the program, files and map the owner pinned (J9 item 5): never pinned, or a map
        # that isn't the pinned one, and it starts with a stand-in; the program and files are checked as it starts
        pin = self.pins().get(name)
        up.trust = pin if isinstance(pin, dict) and pin.get("map_sha256") == u["map"].sha256 else False
        try:
            up.start()
        except StartError as e:
            u["why"] = self.clean(str(e), token)
            u["told"] = "it didn't start (the broker's journal says why)"   # its own words, to the owner (J14 8)
            self.event("start-failed", server=name)
            self.say("start:" + name, "%s didn't start: %s" % (name, u["why"]))
            return u
        if up.withheld and token is not None:
            u["withheld"] = True
            self.event("login-withheld", server=name)
            self.say("withheld:" + name, "%s was started with a stand-in in place of its login: %s, so its calls "
                     "are refused until the owner reads what changed and pins it (%s pin %s)" % (
                         name, "its program, files, map or entry in the broker's config aren't the pinned ones"
                         if isinstance(pin, dict) else "it has never been pinned", BIN, name))
        with self._mu:
            if self.ups.get(name) is not u:              # restarted again meanwhile
                up.stop("the server restarted")
                return u
            u["up"] = up
        self._judge_pin(name, u, up.tools, up.tools_gen)
        if up.list_gen != up.tools_gen:
            # it said its list changed before the broker took it on (during its first listing, or just after): that
            # re-check found no server to judge, so it runs now (J2 item 2)
            up.kick()
        return u

    def _observed(self, name, u, tools):
        """What the broker sees of a server: its tool list's hash as served, and the list itself scrubbed of every
        login (it is written to observed.json, and a pin made from it is what the agent is shown)."""
        up = u["up"]
        shown = self.clean(tools, up.token)
        return {"binary": up.binary_sha256, "files": dict(up.files_sha256), "tools_sha256": tools_sha256(tools),
                "map_sha256": u["map"].sha256, "launch_sha256": launch_sha256(up.conf),
                "launch_keys": list(LAUNCH_KEYS), "launch_sha256_j10": launch_sha256(up.conf, J10_LAUNCH_KEYS),
                "tools": shown, "server_info": self.clean(up.server_info, up.token),
                "map_fit": u["map"].fit(shown), "unjudged": u["map"].unjudged(shown)}

    def _judge_pin(self, name, u, tools, gen):
        obs = self._observed(name, u, tools)
        with self._mu:
            if self.ups.get(name) is not u:
                return
            if u.get("gen") is not None and gen is not None and gen < u["gen"]:
                return                                   # an older listing than the one judged already
            u["observed"] = obs
            u["gen"] = gen
            allobs = fsutil.read_json(self.observed_path, {}) or {}
            allobs[name] = dict(obs, at=int(self.clock()))
            fsutil.write_json(self.observed_path, allobs)
            pin = self.pins().get(name)
            diff = pin_differences(pin, obs)
            told = pin_differences(pin, obs, told=True)
            if obs["unjudged"]:
                # a served tool's input field the map neither judges nor knows: never served unjudged, whatever the
                # pin says (J6 item 5)
                diff = diff + ["its map doesn't judge these input fields of its served tools: %s" % ", ".join(
                    obs["unjudged"])[:300]]
                told = told + ["its map doesn't judge %d input field(s) of its served tools" % len(obs["unjudged"])]
            up = u.get("up")
            fwd = up.forwarder if up is not None else None
            if fwd is not None:
                # the login is added only while the pin matches whole: its program, files and entry (at start) and its
                # tool list and map (here)
                if diff or up.withheld or not up.token:
                    fwd.disarm()
                else:
                    fwd.arm(up.stand_in, up.login)
            if diff:
                u["state"] = "pin"
                u["why"] = "; ".join(diff)
                u["told"] = "; ".join(told)
                u["pinned"] = pin
                self.event("pin-mismatch", server=name, why=u["why"])
                # where the owner looks: the journal, not only status (J8 item 6: a Python update turns Slack off)
                self.say("pin:" + name, "%s's pin doesn't match (%s): every call to it is refused until the owner "
                         "reads what changed and pins it again: %s pin %s" % (name, u["why"], BIN, name))
            else:
                u["state"], u["why"], u["told"], u["pinned"] = "ok", None, None, pin
                if self.__dict__.get("_said", {}).get("pin:" + name):
                    self.say("pin:" + name, "%s's pin matches again: its calls run." % name)
        self.write_status()

    def _list_changed(self, up, gen):
        """The server says its tool list changed: listed again, and judged against the pin (one at a time per
        server: the upstream runs them so). gen: the list_gen this listing answers to."""
        with self._mu:
            u = self.ups.get(up.name)
            if not u or u.get("up") is not up:
                return
        self.write_status()                              # checking, from the start of the re-check (J3 item 10)
        try:
            tools = up.list_tools()
        except UpstreamError as e:
            with self._mu:
                if self.ups.get(up.name) is not u:
                    return
                u["state"], u["why"] = "pin", self.clean("its tool list changed and can't be read again (%s)" % e,
                                                         up.token)
                u["told"] = "its tool list changed and can't be read again"
                u["gen"] = gen
            self.event("pin-mismatch", server=up.name, why=u["why"])
            self.say("pin:" + up.name, "%s's pin doesn't match (%s): every call to it is refused until it lists its "
                     "tools again or the owner pins it again" % (up.name, u["why"]))
            self.write_status()
            return
        self._judge_pin(up.name, u, tools, gen)

    PIN_RETRY_S = 600

    def note_passes(self):
        """A pass that expires within NOTICE_DAYS, said in the journal once (and again if it changes), so a box no one
        looks at doesn't lose every tool on day 30 unwarned (J8 low BX-L14)."""
        from .passes import NOTICE_DAYS
        for e in self.passes.list():
            if e["state"] == "expires soon":
                self.say("pass:" + e["id"], "the pass %s (%s/%s) expires %s, within %d days: grant a new one "
                         "(%s pass grant)." % (e["id"], e["agent"], e["harness"], time.strftime(
                             "%Y-%m-%d %H:%M UTC", time.gmtime(e["expires"])), NOTICE_DAYS, BIN))

    def watch(self, every=1.0):
        """Keep looking: a re-pin or a changed login restarts the server it concerns; a server that stopped is started
        again (at most every 10 seconds); a server whose pin didn't match is started again now and then (every
        PIN_RETRY_S, ten minutes), so one whose tool list differed at one start (GitHub's, with a classic token, when
        the scope lookup failed: J6 item 6) isn't left refusing every call until the owner looks."""
        last_try = {}
        last_pin_try = {}
        passes_said = 0.0
        while not self._stop:
            time.sleep(every)
            try:
                self.report_maps()
            except Exception as e:                       # the watch never stops the broker
                self.event("watch-fault", kind=type(e).__name__)
            if time.monotonic() - passes_said >= 3600:
                passes_said = time.monotonic()
                try:
                    self.note_passes()
                except Exception as e:
                    self.event("watch-fault", kind=type(e).__name__)
            try:
                st = fsutil.mtime(self.pins_path)
                if st != self._pins_seen:
                    # only a server whose own pin changed is restarted on it: the others' calls go on (J4 item 11)
                    new = self.pins()
                    moved = [n for n in sorted(self.c["upstreams"]) if new.get(n) != self._pins_held.get(n)]
                    self.event("pins-changed", servers=moved)
                    try:
                        for name in moved:
                            self.start_upstream(name)
                    finally:
                        self._pins_held = new
                        self._pins_seen = st             # taken once each was restarted on it: its calls wait
                    self.write_status()
                    continue
                for name, conf in sorted(self.c["upstreams"].items()):
                    u = self.ups.get(name) or {}
                    login_moved = conf.get("login") and self.store.stamp(conf["login"]) != self._login_seen.get(name)
                    dead = u.get("state") == "ok" and (u.get("up") is None or not u["up"].alive) or \
                        u.get("state") == "down"
                    if u.get("state") != "pin":
                        last_pin_try.pop(name, None)
                    elif name not in last_pin_try:
                        last_pin_try[name] = time.monotonic()            # stuck from now: tried again in a while
                    stuck = u.get("state") == "pin" and not u.get("starting") and \
                        time.monotonic() - last_pin_try.get(name, time.monotonic()) >= self.PIN_RETRY_S
                    if stuck:
                        last_pin_try[name] = time.monotonic()
                        self.event("pin-retry", server=name)
                    if login_moved or stuck or (dead and time.monotonic() - last_try.get(name, -10) >= 10):
                        last_try[name] = time.monotonic()
                        # the old login stays held until the old server is gone (its own label): never dropped here
                        self.start_upstream(name)
                        self.write_status()
            except Exception as e:                       # the watch never stops the broker
                self.event("watch-fault", kind=type(e).__name__)

    def stop(self):
        self._stop = True
        with self._mu:
            for u in self.ups.values():
                if u.get("up"):
                    u["up"].stop("the broker stopped")
        for f in self.forwarders.values():
            f.disarm()
            try:
                f.stop()
            except OSError:
                pass
        self._fwd_flush()

    # ------------------------------------------------------------------ what the agent sees
    def tools_for_agent(self):
        """Every tool the owner pinned, of every server, as <server>__<tool>, but those the map hides and those whose
        class is pay. The pinned list,
        never the server's live one, so a description changed since the pin never reaches the agent. A server whose
        map can't be read lists nothing: which of its tools the map hides can't be known."""
        out = []
        with self._mu:
            items = sorted(self.ups.items())
        pins = self.pins()
        for name, u in items:
            pin = pins.get(name)
            pin = pin if isinstance(pin, dict) else {}   # an entry that isn't an object: nothing served (J11 FR-L2)
            m = u.get("map")
            if m is None:
                continue
            for t in pin.get("tools") or []:
                tn = t.get("name")
                if not isinstance(tn, str) or m.hidden(tn) or m.klass(tn) == "pay":
                    # a tool whose every call pays is refused on every call in v0: never listed, so the agent isn't
                    # offered it (a call to it is still refused as pay, on the record: box test B2)
                    continue
                e = {k: t[k] for k in ("description", "inputSchema", "annotations", "title") if k in t}
                e["name"] = name + SEP + tn
                e.setdefault("inputSchema", {"type": "object"})
                out.append(e)
        return out

    def _served(self, name, m=False):
        """(server, tool, pinned tool) for a name the agent may call, else None. m: the map to judge it by (the
        record's, by default)."""
        if not isinstance(name, str) or SEP not in name:
            return None
        server, tool = name.split(SEP, 1)
        if server not in self.c["upstreams"]:
            return None
        if m is False:
            m = (self.ups.get(server) or {}).get("map")
        if m is not None and m.hidden(tool):
            return None
        p = self.pins().get(server)
        for t in (p if isinstance(p, dict) else {}).get("tools") or []:
            if t.get("name") == tool:
                return server, tool, t
        return None

    # ------------------------------------------------------------------ one call
    def _now(self, server, settle=SETTLE_S, stop_if=None):
        """(record, state, why, map, server, gen) as they are now; a call waits up to `settle` seconds for a re-check
        of a list the server said changed, and is judged on what that re-check found. State "checking": the re-check
        hadn't finished by then (the pin may well match: never said to be a pin that doesn't, J3 item 11)."""
        end = time.monotonic() + settle
        kicked = False
        while True:
            # the owner pinned this server again and the watch hasn't restarted it on its new pin yet: wait for that
            # (a server whose own pin didn't change goes on: J4 item 11)
            repinned = self._pins_seen is not None and fsutil.mtime(self.pins_path) != self._pins_seen and \
                self.pins().get(server) != self._pins_held.get(server)
            with self._mu:
                u = self.ups.get(server) or {"state": "down", "why": "it isn't started", "told": "it isn't started"}
                # why, in the words the agent is told: never the server's own (J14 item 8); the detail is in the
                # journal and status
                snap = (u, u["state"], u.get("told") or TOLD.get(u["state"]), u.get("map"), u.get("up"), u.get("gen"))
            up, gen = snap[4], snap[5]
            settled = not u.get("starting") and (snap[1] != "ok" or up is None or not up.alive or up.list_gen == gen)
            if not repinned and settled:
                return snap
            if stop_if is not None and stop_if():
                return snap                              # the caller looks at why itself (J6 items 10, 16)
            if not settled and not kicked and up is not None and up.alive and up.list_gen != gen:
                up.kick()                                # a re-check is running, or starts now: never left undone
                kicked = True
            if time.monotonic() >= end or self._stop:
                if u.get("starting") and not repinned:
                    return snap
                if repinned:
                    return snap[:1] + ("pin", "its pin was changed and the server is being started on it") + snap[3:]
                return snap[:1] + ("checking", "its tool list changed and is being read again") + snap[3:]
            time.sleep(0.05)

    def _moved(self, server, u, up, settle=SETTLE_S, stop_if=None):
        """(None, gen) if the server the call was judged on is still the live one and its pin matches (a list it said
        changed meanwhile was listed again and found the pinned one); else ((reason, line), None) for the daemon and
        the agent: reason "checking" when the list is still being read again after `settle` seconds."""
        u2, state, why, _, up2, gen2 = self._now(server, settle, stop_if)
        if u2 is not u or up2 is not up or up is None or not up.alive:
            return ("down", "%s restarted while the call waited, so it wasn't sent: make it again." % server), None
        if state == "checking":
            return ("checking", CHECKING_LINE % server), None
        if state != "ok":
            return ("pin", self._pin_line(server, why)), None
        return None, gen2

    @staticmethod
    def _pin_line(server, why):
        return "%s's pin doesn't match: %s. The owner re-pins it (%s pin %s) once they've looked." % (
            server, why, BIN, server)

    CONFIRM_TRIES = 5

    def call(self, name, args, cancel=None, status=None, alive=None, who=None, still=None):
        """One call, judged and (if the daemon says so) run. cancel: an Event the agent's side sets when it stops
        waiting (notifications/cancelled, or it hung up); alive: a check that the agent's connection is still open.
        Either closes an ask as gone, and stops a call let run that hasn't been sent yet (J6 item 16). status: a dict
        the broker notes what the call waits on in ("the owner's answer", "the server"), for the keep-alives. who: the
        agent's pass and session, so an ask is shared only by that agent's own identical calls. still: None while the
        agent's pass is still good, else why not: looked at while an ask waits and right before a held call is sent,
        so a pass revoked meanwhile never has its call run (J6 item 10)."""
        found = self._served(name)
        if found is None and self.__dict__.get("_pins_problem") and isinstance(name, str) and SEP in name and \
                name.split(SEP, 1)[0] in self.c["upstreams"]:
            # no pin can be read at all: a pin that doesn't match, on the record, never a fault (J20 generalist L2).
            # The tool's name is the agent's text, so its row holds its digest, as an unknown tool's does
            import hashlib
            server = name.split(SEP, 1)[0]
            return self._refuse(server, "unserved-" + hashlib.sha256(name.encode("utf-8", "surrogatepass"))
                                .hexdigest()[:24], "pin", "the broker can't read its pins file, so it holds no pin for "
                                "%s and refuses every call to it until the owner pins it again: %s pin %s" % (
                                    server, BIN, server))
        if found is None:
            self._unknown(name)
            raise RpcError(-32602, "Unknown tool: %s" % str(name)[:100])
        server, tool, pinned = found
        if args is None:
            args = {}
        u, state, why, m, up, gen = self._now(server)
        # what the broker stops itself is still the daemon's to record (BL2, BL3, BL6)
        if state == "pin":
            return self._refuse(server, tool, "pin", self._pin_line(server, why), args)
        if state == "checking":
            return self._refuse(server, tool, "checking", CHECKING_LINE % server, args)
        if state != "ok" or up is None or not up.alive:
            if u.get("no_login"):
                # not a server that restarts in seconds: the owner must add its login (J17 generalist L4). The
                # daemon's line says so; the broker's names the server, and why only where it isn't the daemon's
                # (a login that can't be opened): the reason said once (J20 generalist, cosmetic)
                told = why or "no login is held for it"
                return self._refuse(server, tool, "login", "(%s%s)" % (
                    server, "" if told == "no login is held for it" else ": " + told), args)
            return self._refuse(server, tool, "down", "%s isn't running at the broker%s." % (
                server, ": " + why if why else ""), args)
        # judged again on the record the call runs on: a re-pin it waited for may hide or drop the tool, or change
        # its schema (J14 item 9)
        found = self._served(name, m)
        if found is None:
            self._unknown(name)
            raise RpcError(-32602, "Unknown tool: %s" % str(name)[:100])
        pinned = found[2]
        if not isinstance(args, dict):
            return self._refuse(server, tool, "args", "the call's arguments aren't an object.", args)
        bad = strict_problem(args)
        if bad:
            # NaN, Infinity, a number that overflowed as it was read, or nesting past 64: a line its server can't
            # read ends the server's session for every agent, so it is refused before the daemon is asked (J5 item 1)
            return self._refuse(server, tool, "args", "The call's input %s, so it wasn't sent: send plain JSON." % bad,
                                args)
        schema = pinned.get("inputSchema") or {}
        props = schema.get("properties") if isinstance(schema, dict) else None
        # a field the pinned schema doesn't name is refused, whatever additionalProperties says: the map judges only
        # the fields it names, so one no schema names would go unjudged (J6 item 5: another route)
        extra = sorted(k for k in args if not isinstance(props, dict) or k not in props)
        if extra:
            return self._refuse(server, tool, "args", "%s takes no field named %s." % (
                tool, ", ".join(map(str, extra))[:200]), args)
        extra = extra_fields(args, schema)
        if extra:
            # and none deeper: a file of push_files giving its own owner or repo, or Path beside path (J10 GEN-L6)
            return self._refuse(server, tool, "args", "%s takes no field named %s." % (
                tool, ", ".join(extra)[:200]), args)
        try:
            dests = m.dests(tool, args, self._account(server))
        except DestRefused as e:
            return self._refuse(server, tool, "dest", "%s: %s." % (tool, e), args)
        rid = os.urandom(8).hex()                        # asked again with it, the daemon answers as it did (J6 17)
        # noted until it is written to its server or settled: a broker that stops or crashes meanwhile tells the
        # daemon it was stopped, once it starts again (J7 item 9)
        jkey = "call:" + rid
        if not self._hold(jkey, {"ref": {"call": rid}, "code": "unconfirmed", "server": server, "tool": tool}):
            # past HELD_MAX notes a call would go on with none, so a broker that stopped couldn't tell the daemon of
            # it: refused instead, with its own reason (J24 generalist G-L2: fail closed; J25 F-L3: never called busy,
            # which says the daemon was busy with large calls)
            return self._refuse(server, tool, "full", "the broker holds as many unsettled calls as it can note (%d), "
                                "so this one wasn't judged or sent: make it again in a moment." % self.HELD_MAX, args)
        try:
            return self._call(server, tool, args, m, u, up, dests, rid, jkey, cancel, status, alive, who, still)
        finally:
            self._unhold(jkey)

    def _call(self, server, tool, args, m, u, up, dests, rid, jkey, cancel, status, alive, who, still):
        busy_end = time.monotonic() + self.busy_wait
        lost = 0
        first = None                                     # when the check the daemon may have judged was first sent
        while True:
            if first is None:
                first = time.monotonic()
            try:
                # the pinned map's sha256 goes with the check: the daemon reads which tools reach paths their call
                # doesn't name from that map, believed only while its sha256 is this one (J19 item 1)
                v = self.link.check(server, tool, dests or None, m.klass(tool, args), inp=args, who=who, rid=rid,
                                    map_sha256=m.sha256)
                break
            except DaemonBusy:
                # a large call past the two the daemon takes at once: it waits for a place, then is refused on the
                # record with a small body, never dropped unrecorded (J3 item 3)
                if not lost:
                    first = None                         # turned away unread: nothing was judged
                if time.monotonic() >= busy_end or self._stop or (cancel is not None and cancel.is_set()):
                    busy_line = ("the daemon was busy with other large calls for %d seconds, so this one wasn't judged "
                                 "or sent: make it again." % self.busy_wait)
                    if lost:
                        # an earlier answer was lost: the daemon may have judged it (J7 item 5: another route). Told
                        # now, by the request id the daemon keeps each verdict under (J22: one judgement per call): a
                        # call it let run is marked stopped (its own rows, counted once); one it refused or paused,
                        # or that waits on an ask, has its row already, and the daemon says so; only one it never
                        # judged gets the busy refusal's row, so the call is one count either way (J20 generalist L3)
                        try:
                            got = self.link.stopped({"call": rid}, "unconfirmed")
                            aid = got.get("ask")
                            if isinstance(aid, str):
                                # judged an ask, not a call: nothing ran. This call lets go of the ask; the daemon
                                # closes it only if no other call it told to wait on it is left (J22 L5)
                                try:
                                    self.link.ask(aid, gone=True, rid=rid)
                                except DaemonDown:
                                    self._close_later(aid, None, rid)
                                self.event("ask-gone", why="asked, its answer lost, then the daemon was busy")
                                return text_result("refused: the daemon was busy with other large calls for %d "
                                                   "seconds after it asked the owner about this call, so it wasn't "
                                                   "sent and the ask was let go: make it again." % self.busy_wait)
                            if got.get("judged") in ("refused", "paused"):
                                # judged before its answer was lost: the agent is told the daemon's own line, never
                                # "busy" (J22 generalist G-L2)
                                self.event("judged-before", server=server, tool=tool, verdict=got["judged"])
                                return text_result(str(got.get("line") or "refused")[:500])
                            self.event("stopped-recorded", server=server, tool=tool,
                                       why="judged before its answer was lost, then the daemon was busy")
                            return text_result("refused: " + busy_line)
                        except NoSuchCall:
                            pass                         # never judged: the busy refusal below is its one row
                        except DaemonDown:
                            self._stop_later({"call": rid}, "unconfirmed", server, tool, "the daemon's answer was lost")
                            return text_result(DAEMON_DOWN_LINE)
                    return self._refuse(server, tool, "busy", busy_line, args)
                time.sleep(0.2)
            except AnswerLost as e:
                # the daemon may have judged it and its answer was lost: asked again with the same id, it answers as
                # it did, never judging it twice (J6 item 17)
                lost += 1
                if lost <= 2 and not self._stop:
                    time.sleep(0.5 * lost)
                    continue
                self.event("daemon-down", server=server, tool=tool, why=str(e))
                # not sent: if the daemon let it run, that call (its id is this request's) is told stopped once the
                # daemon answers again; if it didn't, the daemon holds no such call and nothing more is said
                self._stop_later({"call": rid}, "unconfirmed", server, tool, "the daemon's answer was lost")
                return text_result(DAEMON_DOWN_LINE)
            except DaemonDown as e:
                self.event("daemon-down", server=server, tool=tool, why=str(e))
                if lost:
                    # an answer lost before, then no daemon at all: it may have let the call run (J7 item 5)
                    self._stop_later({"call": rid}, "unconfirmed", server, tool, "the daemon's answer was lost")
                return text_result(DAEMON_DOWN_LINE)
        verdict = v.get("verdict")

        def gone():
            """(code, line) if the call, let run, mustn't be sent now: the agent left, or its pass is no longer
            good (J6 items 10, 16); else None."""
            if (cancel is not None and cancel.is_set()) or (alive is not None and not alive()):
                return "gone", "the agent stopped waiting after the call was let run, so it wasn't sent."
            why = still() if still is not None else None
            if why:
                return "pass", "the agent's pass %s while the call waited, so it wasn't sent." % why
            return None
        if verdict == "stopped":
            # asked again after a lost answer, the daemon confirmed the call as a held one, and it no longer runs
            # (paused, off the list, or past its fifteen minutes: J7 item 2): not sent. Marked stopped already,
            # unless the daemon couldn't write then: told later
            if v.get("marked") is False:
                self._stop_later({"call": v.get("call") or rid}, "unconfirmed", server, tool,
                                 "the daemon couldn't mark it stopped then")
            return text_result(str(v.get("line") or "refused: the daemon no longer lets it run.")[:500])
        if verdict == "ask":
            if status is not None:
                status["waiting"] = "the owner's answer"
            if isinstance(v.get("ask"), str):
                # waiting on the owner now: a broker that stops meanwhile closes the ask, and marks it stopped if the
                # owner's allow was taken (J7 item 9)
                self._hold(jkey, {"close": v["ask"], "server": server, "tool": tool, "rid": rid})
            # the server is looked at again before each look at the ask, the look that takes an allow included: a
            # call whose server moved closes its ask, and is never allowed and then stopped (J2 item 3)
            ask_end = time.monotonic() + self.ask_wait
            info = {}
            ok, line = self._wait(v.get("ask"), v.get("line"), cancel, alive,
                                  moved=lambda: self._moved(server, u, up, settle=0.5)[0], status=status, still=still,
                                  rid=rid, info=info)
            if info.get("st") == "unconfirmed":
                # its allow, asked for again after a lost answer, was no longer good, and the daemon couldn't mark it
                # stopped then: told later (J7 item 2)
                self._stop_later({"ask": v.get("ask"), "rid": rid}, "unconfirmed", server, tool,
                                 "the daemon couldn't mark it stopped then")
            if not ok:
                return text_result(line)
            # held from the poll that took the allow (the first of them, if an answer was lost: J7 item 2)
            judged = info.get("sent", time.monotonic())
            lost = lost or info.get("lost")
            ref = {"ask": v.get("ask"), "rid": rid}
            # the identical calls that shared this ask and still wait on it never run it: their notes go now, before
            # this one is written, so a broker that stops meanwhile never marks stopped the call that ran (J15 item 2)
            self._drop_siblings(v.get("ask"), jkey)
            # allowed: a re-check of its server's list still running is waited for, up to the ask's own time, and
            # never taken for a pin that doesn't match (J3 item 11)
            settle = max(SETTLE_S, ask_end - time.monotonic())
        elif verdict != "ran":
            line = str(v.get("line") or "refused")
            pays = m.why_pays(tool, args)
            if pays:
                # a call naming Copilot where its tool's pay_if says is pay, refused in v0 (J5 item 3): why, in words
                line += " (The tool broker, on %s: %s.)" % (tool, pays)
            if dests and UNNAMED in dests:
                # the daemon names the mark; the agent and the owner are told what it means for this tool
                line += " (The tool broker, on %s: %s; where it acts can't be told from the call, so it is judged as " \
                        "a place that can't be listed.)" % (tool, m.why_unnamed(tool, args, self._account(server)) or
                                                           "it acts where its call doesn't say")
            return text_result(line)
        else:
            # a monotonic clock: the wall clock set back can't make a held call look fresh (J5 item 11). Held from
            # when the check was first sent, not from when its answer came back (a lost answer, asked again: J7
            # item 2)
            judged = first
            ref = {"call": v.get("call")}
            settle = SETTLE_S
            if isinstance(v.get("call"), str):
                self._hold(jkey, {"ref": dict(ref), "code": "unconfirmed", "server": server, "tool": tool})
        # judged while the pin held: still so, on the same live server, right before it is sent (BL6). A call the
        # broker stops after the daemon's verdict is that one call, marked stopped: never judged again (J2 item 3).
        # The agent leaving or its pass going while it waits stops it too (J6 items 10, 16)
        moved, gen = self._moved(server, u, up, settle, stop_if=gone)
        g = gone()
        if g:
            return self._stopped(server, tool, ref, g[0], g[1], args)
        if moved:
            return self._stopped(server, tool, ref, moved[0], moved[1], args)
        if status is not None:
            status["waiting"] = "the server"
        # after any lost answer it is confirmed before it is sent, however soon (J7 item 2)
        confirmed = [float("-inf") if lost else judged]

        def confirm():
            # held past the ran path's short window since it was let run (a slow re-check after an allow, a write
            # waiting behind another): the daemon is asked again whether it still runs (not paused, still on the
            # list), and marks it stopped if not (J4 item 2). Asked outside the server's write lock, so a slow daemon
            # never holds up another call's write; the look right before it is written only checks this was recent
            # enough (J6 item 15)
            if time.monotonic() - confirmed[0] <= SETTLE_S:
                return
            if not (isinstance(ref.get("call"), str) or isinstance(ref.get("ask"), str)):
                raise Unconfirmed("refused: the call waited too long to be sent unchecked, and the daemon gave it no "
                                  "id to check it by.")
            try:
                out = self.link.confirm(ref)
            except NoSuchCall:
                # the daemon holds no such call (stopped already, or past its fifteen minutes): nothing to report
                raise Unconfirmed("refused: the call waited after it was let run, and the daemon no longer holds it, "
                                  "so it wasn't sent: make it again.")
            except DaemonDown as e:
                # reported stopped once the daemon answers again, as an ask is closed (J5 item 9)
                self._stop_later(ref, "unconfirmed", server, tool, str(e))
                raise Unconfirmed("refused: the call waited after it was let run, and the daemon couldn't say it "
                                  "still may (%s), so it wasn't sent: make it again." % e)
            if not out.get("ok"):
                if out.get("stopped") is False:
                    # the daemon said no without marking it stopped (its place wasn't sound then): reported stopped
                    # once it can take it (J5 item 9)
                    self._stop_later(ref, "unconfirmed", server, tool, "the daemon couldn't mark it stopped then")
                raise Unconfirmed(str(out.get("line") or "refused: the daemon no longer lets it run.")[:500] +
                                  " It waited after it was let run, and wasn't sent.")
            confirmed[0] = time.monotonic()

        def last_look():
            # with the write lock held, right before it is written: nothing slow here (J6 item 15)
            g = gone()
            if g:
                raise Held(*g)
            if time.monotonic() - confirmed[0] > SETTLE_S:
                raise Stale()
            # written next: never said not to have run, whatever happens to the broker after (J7 item 9). A note that
            # can't be taken off (its file can't be written) would say so after a restart: the call isn't written then
            # (J15 low L4)
            if not self._unhold(jkey):
                raise Held("unconfirmed", "refused: the broker couldn't note that the call is being sent (its state "
                                          "folder can't be written), so it wasn't sent: make it again.")
        res = None
        for _ in range(self.CONFIRM_TRIES):
            try:
                confirm()
                res = up.call(tool, args, self.call_timeout, expect_gen=gen, before=last_look)
                break
            except Stale:
                continue                                 # it waited behind another write: confirmed again
            except Unconfirmed as e:
                return text_result(e.line)
            except Held as e:
                return self._stopped(server, tool, ref, e.code, e.line, args)
            except Unwritable as e:
                # never reached for an input the broker checked (above): the last look before a line is written
                return self._stopped(server, tool, ref, "args", "%s/%s: %s." % (server, tool, e), args)
            except ListMoved:
                return self._stopped(server, tool, ref, "pin", self._pin_line(server, "its tool list changed while "
                                                                              "the call waited"), args)
            except NotSent:
                return self._stopped(server, tool, ref, "down", "%s stopped while the call waited, so it wasn't "
                                     "sent: make it again." % server, args)
            except UpstreamError as e:
                res = text_result("%s/%s didn't complete at the server: %s" % (server, tool, e))
                if e.detail is not None:
                    res["structuredContent"] = {"error": e.detail}    # as the server sent it (J23)
                return self._from_server(up, res)
        else:
            return self._stopped(server, tool, ref, "unconfirmed", "it waited behind other calls to %s for too long "
                                 "after it was let run, so it wasn't sent: make it again." % server, args)
        if not isinstance(res, dict):
            return text_result("%s/%s's server answered with something that isn't a tool result" % (server, tool))
        return self._from_server(up, res)

    def _from_server(self, up, res):
        """A server's answer, scrubbed here of that server's own login as well as every held one: a login changed
        meanwhile is still found in it."""
        size = answer_size(res)
        if size * SCRUB_MB_PER_MB > SCRUB_ALONE_MB << 20:
            # too heavy to scrub within the unit's memory: withheld whole, saying why, before the scrub starts (J28 box
            # BX-L1); weighed by its values as well as its characters (J29 BX-M1, BX-L1)
            self.event("withheld-size", server=up.name, chars=size)
            return {"content": [{"type": "text", "text": "the answer was withheld whole: it weighs as %.1f MB of text "
                                 "(its characters, and its values: each string, number, key and container), larger "
                                 "than the broker can read within its memory (%.1f MB at most) (the tool broker's "
                                 "redactor)" % (size / (1 << 20), SCRUB_ALONE_MB / SCRUB_MB_PER_MB)}],
                    "isError": True}
        try:
            # each scrub holds room for the memory it will take, as its answer's size says; a large answer waits for
            # room rather than running beside others (J26 box BX-L1; J29: weighed by values too, a bound the scrub keeps)
            with self.scrub_room.hold(size):
                out, n = self.redactor.scrub_answer(res, also=(up.token,) if up.token else ())
        except RecursionError:
            return text_result("%s's server answered with something nested too deep to check, so it isn't passed "
                               "on." % up.name)
        if n:
            self.event("redacted", count=n)
        return out

    def _account(self, server):
        return (self.c["upstreams"].get(server) or {}).get("account")

    def _stopped(self, server, tool, ref, code, why, args=None):
        """A call the daemon judged (ran, or an ask the owner allowed) that the broker stops before it is sent: the
        daemon marks that one call stopped, by the id it gave with its verdict, and records one row naming it (J2
        item 3). Never judged again as a second call. A daemon that gave no id, or can't be reached, is told nothing
        more: the broker's own events say so."""
        if not (isinstance(ref.get("call"), str) or isinstance(ref.get("ask"), str)):
            self.event("stopped-unrecorded", server=server, tool=tool, why="the daemon gave the call no id")
            return text_result("refused: " + why)
        try:
            self.link.stopped(ref, code)
        except NoSuchCall:
            self.event("stopped-unrecorded", server=server, tool=tool, why="the daemon holds no such call")
        except DaemonDown as e:
            # tried again once the daemon answers, for up to fifteen minutes (J5 item 9: another route to its state)
            self._stop_later(ref, code, server, tool, str(e))
        return text_result("refused: " + why)

    def _stop_later(self, ref, code, server, tool, why):
        """A call the daemon let run that the broker didn't send, which the daemon couldn't be told of now (no answer,
        or a place it couldn't write to then): told once it answers again, tried with a growing wait for up to fifteen
        minutes (the daemon keeps a call's id that long), in a thread of its own, as an ask given up on is closed. Until
        then the broker's own events say it was stopped and not yet recorded (J5 item 9)."""
        self.event("stopped-unrecorded", server=server, tool=tool, why=why, later=True)
        # kept in the broker's state too, so a broker that stops before it is told tells it once it starts again
        # (J7 item 9)
        key = "stop:" + json.dumps(ref, sort_keys=True)
        rec = {"ref": dict(ref), "code": code, "server": server, "tool": tool}
        self._hold(key, rec)
        self._tell_later(key, rec, self.CLOSE_LATER_S)

    def _refuse(self, server, tool, code, why, args=None):
        dests = None
        m = (self.ups.get(server) or {}).get("map")
        if m is not None and isinstance(args, dict):
            try:
                dests = m.dests(tool, args, self._account(server)) or None   # where the call would have acted
            except DestRefused:
                dests = None
        same = None
        if (code in PASSING or code in ("dest", "args")) and args is not None:
            # a reason that passes, or the call's own fields or places: the input's digest tells this call from
            # another, so a different call isn't told it was refused again (J4 item 8; J14 item 7)
            import hashlib
            try:
                same = hashlib.sha256(json.dumps(args, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                                      .encode("utf-8", "surrogatepass")).hexdigest()
            except (ValueError, TypeError, RecursionError):
                same = None
        try:
            v = self.link.check(server, tool, dests, None, refuse=code, same=same)
        except DaemonDown as e:
            self.event("daemon-down", server=server, tool=tool, why=str(e))
            return text_result(DAEMON_DOWN_LINE)
        # whatever the daemon says of it, a call the broker stops never runs: the daemon's line, then the broker's why
        line = str(v.get("line") or "refused") if v.get("verdict") in ("refused", "paused") else "refused:"
        return text_result(line + " " + why)

    def unknown_call(self, tool):
        """A request for something the broker doesn't serve that would act if it did (resources/read): a refused row
        on the daemon's record, as the broker's own server's tool (J2 item 6)."""
        try:
            self.link.check(BROKER_SERVER, tool, None, None, refuse="unknown")
        except DaemonDown as e:
            self.event("daemon-down", server="-", tool="-", why=str(e))

    def unreadable(self):
        """A request with a good pass that the broker can't read (over its size, not JSON, nested too deep): it may be
        a tool call, so it is a refused row on the daemon's record (`trigpoint/unreadable_request`, reason args),
        never dropped unrecorded (J3: another route to item 3's and item 4's state)."""
        try:
            self.link.check(BROKER_SERVER, "unreadable_request", None, None, refuse="args")
        except DaemonDown as e:
            self.event("daemon-down", server="-", tool="-", why=str(e))

    def malformed(self):
        """A request with a good pass carrying a tools/call that the broker won't take as one (a batch, no id, an id
        that isn't a number or a short string, jsonrpc not 2.0, a session header that isn't one): never run, and a
        refused row on the daemon's record (`trigpoint/malformed_request`, reason args), as an unreadable request is
        (J4 item 5)."""
        try:
            self.link.check(BROKER_SERVER, "malformed_request", None, None, refuse="args")
        except DaemonDown as e:
            self.event("daemon-down", server="-", tool="-", why=str(e))

    def _unknown(self, name):
        """A call to a tool name the broker doesn't serve (not a pinned tool of its servers, or one the map hides) is
        on the record too: a refused row, reason `unknown` (Amendment 1). It never reaches a server."""
        import hashlib
        text = name if isinstance(name, str) else repr(name)
        server = text.split(SEP, 1)[0] if SEP in text else None
        # never written as given: a name no pin served is the agent's own text, so the signed row holds its digest,
        # under its server when that is a configured one (J13 generalist L6)
        tool = "unserved-" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:24]
        if server not in self.c["upstreams"]:
            server = BROKER_SERVER
        else:
            # a tool its pin holds (one the map hides) is the server's own name: recorded as it is
            pin = self.pins().get(server)
            name_ = text.split(SEP, 1)[1]
            if isinstance(pin, dict) and any(isinstance(t, dict) and t.get("name") == name_
                                             for t in pin.get("tools") or []):
                tool = name_[:200]
        try:
            self.link.check(server, tool, None, None, refuse="unknown")
        except DaemonDown as e:
            self.event("daemon-down", server="-", tool="-", why=str(e))

    ANSWERED = {"declined": "refused: the owner didn't allow it (declined).",
                "expired": "refused: the owner didn't allow it (no answer in time).",
                "used": "refused: the owner allowed this call once, and that once went to the same call made just "
                        "before it by this agent (one ask is shared by its identical calls, and runs once). Make it "
                        "again if it still needs to run.",
                "overtaken": "refused: the owner allowed it, then the tool list changed, so it didn't run.",
                "paused": "refused: the owner allowed it, but the agent is paused, so it didn't run.",
                "gone": "refused: the ask was closed before it ran.",
                "stopped": "refused: the owner allowed it, then it was stopped before it was sent (its server restarted "
                           "or its pin stopped matching; an identical call whose answer was lost took the allow and "
                           "then stopped waiting; or, asked again after an answer was lost, the agent was paused, the "
                           "list no longer let it run, or the allow was too old). Make it again if it still needs to "
                           "run.",
                "unconfirmed": "refused: the owner allowed it, but asked again after an answer was lost, the daemon "
                               "couldn't confirm it still may run, so it wasn't sent. Make it again if it still needs "
                               "to run.",
                "unreachable": "refused: the daemon couldn't be reached while the call waited, so it doesn't go out."}

    CLOSE_LATER_S = 900          # how long an ask the broker gave up on is tried to be closed, while the daemon is away

    def _close_later(self, ask_id, refuse=None, rid=None, mine=False):
        """Close an ask as gone once the daemon answers again: tried with a growing wait between tries, for up to
        fifteen minutes (an ask waits ten at most), in a thread of its own; kept in the broker's state too, so a broker
        that stops meanwhile closes it once it starts again (J7 item 9)."""
        key = ("mine:%s:%s" % (ask_id, rid)) if mine else "close:" + str(ask_id)
        rec = {"close": ask_id, "refuse": refuse, "rid": rid}
        if mine:
            rec["mine"] = True                           # only an allow this rid took is stopped (J20 generalist L1)
        self._hold(key, rec)
        self._tell_later(key, rec, self.CLOSE_LATER_S)

    def _wait(self, ask_id, line, cancel=None, alive=None, moved=None, status=None, still=None, rid=None, info=None):
        """Wait for the owner's answer to an ask, as the hook does: (allowed, line). The agent's side cancelling (cancel
        set) or hanging up (alive() false) closes the ask as gone, so it can't be allowed after; so does the call's
        server moving (moved() a (reason, line): restarted, or its pin doesn't match), which the daemon is told. All
        three are checked right before each look at the ask, the look that takes an allow and runs the call
        included. info: a dict told the status that ended the wait (st), when the poll that took the allow was first
        sent (sent: the first since the last answer saying it waits, a lost one included) and whether an answer was
        lost on the way (lost), so the call is held from then (J7 item 2)."""
        info = {} if info is None else info
        if not isinstance(ask_id, str):
            return False, "refused: the daemon's ask carried no id."
        # identical calls of one agent's session share one ask (the daemon's): one that stops waiting closes it only
        # when it is the last one waiting, so a caller that hangs up never takes the ask from the others (J12 L2)
        with self._waiters_mu:
            self._waiters[ask_id] = self._waiters.get(ask_id, 0) + 1
        gone = [False]                                   # this caller's place given back already (under the lock)
        try:
            return self._wait_one(ask_id, line, cancel, alive, moved, status, still, rid, info, gone)
        finally:
            if not gone[0]:
                self._leave(ask_id)

    def _leave(self, ask_id):
        """This caller stops waiting on the ask: how many others still wait on it. Looked at and given back under
        one hold of the lock, so two callers leaving together never both see the other one (J13 fix reviewer L3)."""
        with self._waiters_mu:
            n = self._waiters.get(ask_id, 1) - 1
            if n > 0:
                self._waiters[ask_id] = n
            else:
                self._waiters.pop(ask_id, None)
            return n

    def _wait_one(self, ask_id, line, cancel, alive, moved, status, still, rid, info, gone):
        sent, lostp = None, False
        end = time.monotonic() + self.ask_wait
        st = "waiting"
        left = False
        stopped = None
        fails, next_poll = 0, 0.0
        while st == "waiting" and time.monotonic() < end and not self._stop:
            if cancel is not None:
                if cancel.wait(self.ASK_POLL_S):
                    left = True
                    break
            else:
                time.sleep(self.ASK_POLL_S)
            if alive is not None and not alive():
                left = True
                break
            revoked = still() if still is not None else None
            if revoked:
                # the agent's pass was revoked (or ran out) while it waited: closed as gone, so an allow after never
                # runs it (J6 item 10)
                stopped = ("pass", "the agent's pass %s while the call waited for the owner, so the ask was closed."
                           % revoked)
                break
            stopped = moved() if moved is not None else None
            if stopped and stopped[0] == "checking":
                # its server's list is being read again: the pin may match, so the ask goes on waiting (J3 item 11);
                # an allow taken now is held to the re-check before the call is sent
                stopped = None
                if status is not None:
                    status["waiting"] = "the owner's answer (its server's tool list is being checked again)"
            elif status is not None:
                status["waiting"] = "the owner's answer"
            if stopped:
                break
            if time.monotonic() < next_poll:
                continue                                 # the daemon didn't answer last time: polled less often
            if sent is None:
                sent = time.monotonic()
            try:
                st = self.link.ask(ask_id, rid=rid)    # rid: a poll whose answer was lost is answered again (J6 17)
                fails = 0
                if st == "waiting":
                    sent, lostp = None, False            # nothing was taken by the polls before this one
            except DaemonDown as e:
                # one failed poll never ends the wait: polled again, less and less often, within the ask's own time
                # (J4 item 10)
                lostp = lostp or isinstance(e, AnswerLost)
                fails += 1
                next_poll = time.monotonic() + min(self.ASK_POLL_S * (2 ** fails), 30)
                st = "waiting"
        info.update(st=st, sent=sent if sent is not None else time.monotonic(), lost=lostp)
        if st == "approved":
            return True, None
        if st == "waiting" and left and not stopped:
            others = self._leave(ask_id)
            gone[0] = True
            if others > 0:
                # another identical call still waits on this ask: it stays open for that one. The daemon is told,
                # with this call's rid, so it no longer counts this call as holding the ask (J22 L5), and marks
                # stopped an allow a poll of this call's took if its answer was lost (never left counted as run, and
                # the others never told it went to a call); an ask this call didn't take is left open for them
                # (mine: J20 generalist L1)
                try:
                    self.link.ask(ask_id, gone=True, rid=rid, mine=True)
                except DaemonDown:
                    self._close_later(ask_id, None, rid, mine=True)
                self.event("ask-left", why="the agent stopped waiting; %d identical call(s) still wait" % others)
                return False, "refused: the agent stopped waiting (the ask stays open for its identical call)."
        if st == "waiting":
            try:
                # closed: an approval after this never runs it
                # with the call's request id: an allow its poll took, whose answer was lost, is marked stopped by the
                # daemon, never left counted as run (J8 low GEN-L2)
                self.link.ask(ask_id, gone=True, refuse=stopped[0] if stopped else None, rid=rid)
            except DaemonDown:
                # the daemon is away: the ask is closed as gone once it is back, so an allow given meanwhile is
                # never taken for this call (J4 item 10)
                self._close_later(ask_id, stopped[0] if stopped else None, rid)
                if not stopped and not left:
                    return False, self.ANSWERED["unreachable"]
            if stopped:
                self.event("ask-gone", why="the agent's pass was revoked or ran out" if stopped[0] == "pass" else
                           "its server moved")
                return False, "refused: " + stopped[1]
            if left:
                self.event("ask-gone", why="the agent stopped waiting")
                return False, "refused: the agent stopped waiting, so the ask was closed."
            return False, self.ANSWERED["expired"]
        return False, self.ANSWERED.get(st, "refused: the owner didn't allow it (%s)." % str(st)[:40])
