# SPDX-License-Identifier: Apache-2.0
"""An upstream MCP server, run by the broker as a stdio child (newline-delimited JSON-RPC).

It is started by the absolute path of a pinned program: the program is opened, its SHA-256 taken from that open file,
and the child is started from the same open file (/proc/self/fd/N), so what runs is what was hashed. With `user` in its
config it runs as that OS user of its own (the broker drops to it as it starts the child: its unit gives it
CAP_SETUID, CAP_SETGID and CAP_KILL for this), so a compromised server can't read the broker's state (the store's key,
every login, broker.token), another server's environment or the broker's (joint review J5 item 4); its `home` is
its own folder, never in the broker's state, entered by the child after it becomes that user (J6 item 3). Only a user
made for the server is taken (run_as: J6 item 9). Every child drops every capability before it runs (J6 item 8), and
one whose broker died while it started never runs (J6 item 11). Any script it
runs is hashed too (pin_files). The server is never given its service's login (PREREG Amendment 6): it gets a
stand-in of the login's shape, under the name it reads, and an API base on the broker's forwarder (forwarder.py),
which adds the real login on the way out; the rest of the environment is the broker's own short list, never the
broker's. What the child writes to stderr goes to the broker's own log, with every held login removed (read a bounded
piece at a time).

The login is held by the backstop, under a label of this child's own, from before the child starts until it is dead
and both its readers have stopped. A child
being stopped has its answers dropped: a call waiting on it fails as "the server restarted".

When the server says its tool list changed, list_gen moves at once (in the reader, before anything else it reads), and
one re-check at a time runs (on_list_changed(up, gen)), again while list_gen moved since it started. A call sent with
expect_gen is refused before it is written if list_gen moved: the broker runs a call only on a list it judged. A call
that wasn't written at all (NotSent, ListMoved) didn't run; one that was and got no answer may have.

Every line written to the child is strict JSON, nested no deeper than the broker lets a call's input nest: Python's json
reads NaN, Infinity and 1e999 and would write them back as NaN or Infinity, and GitHub's server ends its session on a
line it can't read (those, or nesting past about 1,000), stopping it for every agent (joint review J5 item 1). The
broker refuses such an input before the daemon is asked (strict_problem); a line that still isn't strict is never
written (Unwritable)."""
import hashlib
import itertools
import json
import math
import os
import pwd
import queue
import subprocess
import sys
import threading
import time

from .bounds import READ_MAX_DEPTH, count_raw, utf8, weight
from .forwarder import ROUTES

PROTOCOL = "2025-06-18"
LINE_MAX = 32 << 20
ERROR_DETAIL_MAX = 64 << 10     # a structured error message passed on (as structuredContent.error) up to this size
ERR_LINE_MAX = 64 << 10         # stderr is read this much at a time; the rest of a longer line isn't logged
LINE_MAX_VALUES = 1 << 20       # values a server's line may hold (each string, key, number and container), and its
LINE_MAX_DEPTH = READ_MAX_DEPTH  # nesting: past either it isn't read (J29 BX-M1, BX-L1); a scrub reads MAX_DEPTH
TOOLS_MAX_MB = 256              # what a server's tool list, all its pages, may weigh to read (redact.weight: J29 BX-L1)
FORWARD_ENV = {"github": "GITHUB_HOST", "slack": "SLACK_API_BASE"}
BASE_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
_LABELS = itertools.count(1)
# how deep a call's input may nest (the input object itself is 1): every served tool's schema nests 4 deep at most, and
# GitHub's server ends its session on a line nested past about 1,000 (J5 item 1)
ARGS_DEPTH = 64
ENVELOPE_DEPTH = 2              # a tools/call line holds its input two levels down (the line, then params)


def strict_problem(obj, depth_max=ARGS_DEPTH):
    """Why obj isn't strict JSON every server reads, in words, or None: a number that isn't a JSON number (NaN,
    Infinity, one that overflowed to infinity as it was read, or a whole number past what a double holds), or nesting
    deeper than depth_max (obj itself is depth 1). Looked at without recursion, so any depth can be looked at."""
    stack = [(obj, 1)]
    while stack:
        v, d = stack.pop()
        if isinstance(v, str):
            try:
                v.encode("utf-8")
            except UnicodeEncodeError:
                # a lone surrogate (\ud800): written as other bytes than the daemon bound, so never sent (J8 item 9)
                return "holds text that isn't Unicode (a lone surrogate)"
            continue
        if isinstance(v, bool) or v is None:
            continue
        if isinstance(v, float):
            if not math.isfinite(v):
                return "holds a number that isn't a JSON number (NaN, Infinity, or one too large to read)"
        elif isinstance(v, int):
            if abs(v) > sys.float_info.max:
                return "holds a whole number too large for a server to read"
        elif isinstance(v, (dict, list)):
            if d > depth_max:
                return "nests deeper than %d" % depth_max
            stack.extend((x, d + 1) for x in (v.values() if isinstance(v, dict) else v))
            if isinstance(v, dict):
                stack.extend((k, d + 1) for k in v)      # its keys are text too
        else:
            return "holds something that isn't JSON"
    return None


class UpstreamError(Exception):
    """The server answered a call with a JSON-RPC error, or didn't answer. detail: the error's message when it was a
    list or an object (kept structured, J23)."""
    detail = None


class NotSent(UpstreamError):
    """The call wasn't written to the server at all (it isn't running): it didn't run."""


class ListMoved(NotSent):
    """The server said its tool list changed since the list the call was judged on: the call wasn't sent."""


class Unwritable(NotSent):
    """The line isn't strict JSON, or nests too deep for the server to read: never written, so it didn't run."""


class StartError(Exception):
    pass


class _StartFailed(Exception):
    """The child stopped before its server ran: at which step (the child's report; "" if it said none), why, and
    what subprocess raised."""

    def __init__(self, stage, why, cause):
        Exception.__init__(self, why)
        self.stage, self.why, self.cause = stage, why, cause


# every key of a server's entry in the broker's config: what it runs and with what (command, args, env, pin_files),
# as whom (user, home), which stored login it is given and in which variable (login, token_env), where an account-less
# call is judged (account), and its map's path (J11 item 5: the folder key is home, never cwd, and login and account
# decide what the server gets and where it is judged)
# forward (Amendment 6): the service whose forwarder the server is pointed at, and that forwarder's port
LAUNCH_KEYS = ("command", "args", "env", "pin_files", "user", "home", "login", "token_env", "account", "map", "forward")


# the keys a J10 broker hashed (its launch hash): a pin from then whose entry is unchanged is told apart from an entry
# changed since (J13 fix reviewer L2). A J11 broker hashed LAUNCH_KEYS, without writing them in the pin
J10_LAUNCH_KEYS = ("command", "args", "env", "user", "token_env", "cwd")


def launch_sha256(conf, keys=LAUNCH_KEYS):
    """The sha256 of a server's whole entry in the broker's config (LAUNCH_KEYS: config.load takes no other key).
    Pinned with the program, files and map, so a server whose entry changed (another login, another account, another
    script in Slack's args, a GITHUB_HOST) is given its login only once the owner pins it again (J10 low FR-L3, J11
    item 5)."""
    body = {k: conf.get(k) for k in keys if conf.get(k) is not None}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def stand_in(token):
    """A made-up login of the same kind and length as token: its fixed prefix kept (github_pat_, ghp_, xoxb-...), and
    the rest random letters and digits in the kind's own fixed shape (a fine-grained token's _ after 22, a Slack
    token's two runs of digits). Nothing else of the login is kept, not which of its characters are digits or
    capitals (J15 generalist L5). Never the login."""
    import re
    import secrets
    import string
    pre = re.match(r"(github_pat_|gh[pousr]_|xox[bpae]-|xapp-)?", token).group() or ""
    n = len(token) - len(pre)
    alnum = string.ascii_letters + string.digits

    def rnd(k, pool=alnum):
        return "".join(secrets.choice(pool) for _ in range(max(0, k)))
    while True:
        if pre == "github_pat_" and n > 23:
            body = rnd(22) + "_" + rnd(n - 23)
        elif pre.startswith("xox") and n > 28:
            body = rnd(12, string.digits) + "-" + rnd(13, string.digits) + "-" + rnd(n - 27)
        else:
            body = rnd(n if n > 0 else 8)
        s = pre + body
        if s != token:
            return s


def file_sha256(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        return _fd_sha256(fd)
    finally:
        os.close(fd)


def _fd_sha256(fd):
    h = hashlib.sha256()
    os.lseek(fd, 0, 0)
    while True:
        b = os.read(fd, 1 << 20)
        if not b:
            break
        h.update(b)
    os.lseek(fd, 0, 0)
    return h.hexdigest()


def tools_sha256(tools):
    """The pin of a tools/list answer: its tools in name order, as canonical JSON."""
    canon = sorted(tools, key=lambda t: str(t.get("name")) if isinstance(t, dict) else "")
    return hashlib.sha256(json.dumps(canon, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                          .encode("utf-8", "surrogatepass")).hexdigest()


class ChildFailed(OSError):
    """In the child, before the server runs: a step failed, and the child never runs. stage says which (user,
    capabilities, home, parent), so the start error can name the real cause."""

    def __init__(self, stage, why):
        OSError.__init__(self, why)
        self.stage, self.why = stage, why


def _die_with_parent(parent):
    """In the child, before it runs: killed if the broker dies, so no server is left holding a login. (Linux sends it
    when the thread that started the child ends: the broker starts its children from its main thread and its watch
    thread, which live as long as it does.) A broker that died after the child forked and before this was set sent
    nothing: the child's parent is then another process, and it never runs (J6 item 11)."""
    import ctypes
    if ctypes.CDLL(None, use_errno=True).prctl(1, 9) != 0:   # PR_SET_PDEATHSIG, SIGKILL (Linux)
        raise ChildFailed("parent", "its parent-death signal couldn't be set (errno %d)" % ctypes.get_errno())
    if os.getppid() != parent:
        raise ChildFailed("parent", "the broker ended while the server was being started")


def _no_capabilities():
    """In the child: no capability at all, none ambient, and no new privileges from what it runs (with that, a
    program a root broker runs gets none on exec either). Raises ChildFailed if any step fails."""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    hdr = (ctypes.c_uint32 * 2)(0x20080522, 0)           # _LINUX_CAPABILITY_VERSION_3, this process
    data = (ctypes.c_uint32 * 6)()                        # effective, permitted, inheritable (two words each): none
    if libc.capset(hdr, data) != 0:
        raise ChildFailed("capabilities", "its capabilities weren't dropped (errno %d)" % ctypes.get_errno())
    if libc.prctl(47, 4, 0, 0, 0) != 0:                  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL
        raise ChildFailed("capabilities", "its ambient capabilities weren't dropped (errno %d)" % ctypes.get_errno())
    if libc.prctl(38, 1, 0, 0, 0) != 0:                  # PR_SET_NO_NEW_PRIVS
        raise ChildFailed("capabilities", "no_new_privs wasn't set (errno %d)" % ctypes.get_errno())


def _child(who, home, parent, report):
    """In the child, before the server runs (subprocess's preexec_fn, with cwd left to this): become the server's own
    user if it has one (no extra groups); drop every capability for every child, with or without a user (the broker's
    unit gives it CAP_SETUID, CAP_SETGID, CAP_KILL and CAP_NET_BIND_SERVICE as ambient ones, which a process keeps
    across a change between two users that aren't root, and across exec: J5 item 4, J6 item 8); no new privileges;
    then enter its home, as its own user (a home that is its user's alone, 0700, can't be entered by the broker's:
    J6 item 3); then ask to be killed if the broker dies, after the user change, which clears it, and check the broker
    is still its parent (J6 item 11). Any failure writes why to `report` and raises: the child never runs (never as
    the broker's user, never with a capability)."""
    try:
        if who:
            uid, gid = who["uid"], who["gid"]
            try:
                os.setgroups([])
                os.setresgid(gid, gid, gid)
                os.setresuid(uid, uid, uid)
            except OSError as e:
                raise ChildFailed("user", "the broker can't change user (%s)" % (e.strerror or e))
            if os.getuid() != uid or os.geteuid() != uid or os.getgid() != gid:
                raise ChildFailed("user", "the user didn't change")
        _no_capabilities()
        try:
            os.chdir(home or "/")
        except OSError as e:
            raise ChildFailed("home", "its home %s can't be entered as %s (%s)" % (
                home or "/", "its user" if who else "the broker's user", e.strerror or e))
        _die_with_parent(parent)
    except BaseException as e:
        try:
            os.write(report, ("%s\n%s" % (getattr(e, "stage", "start"), getattr(e, "why", None) or str(e) or
                                          type(e).__name__)).encode("utf-8", "replace")[:1000])
        except OSError:
            pass
        raise


def broker_capabilities():
    """The broker's own capability sets as numbers ({"CapEff": ..., "CapPrm": ..., "CapAmb": ...}), from
    /proc/self/status; {} where they can't be read."""
    try:
        with open("/proc/self/status") as f:
            return {k: int(v.strip(), 16) for k, v in (line.split(":", 1) for line in f if ":" in line)
                    if k in ("CapEff", "CapPrm", "CapAmb", "CapInh")}
    except (OSError, ValueError):
        return {}


# users DEPLOY.md (and the daemon's) name for other roles: never a server's (J6 item 9)
NOT_SERVER_USERS = ("root", "agent", "trigpoint", "standby", "trigpoint-tools", "nobody", "nfsnobody")
NO_LOGIN_SHELLS = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false")


class Upstream:
    LOG_MAX = 8 << 20            # upstream-NAME.log past this moves to upstream-NAME.log.1, and starts again
    trust = None                 # the pin the login is given against (start); None: no check (pin's own start)
    withheld = False             # started with a stand-in in place of its login (its program isn't the pinned one)

    def __init__(self, name, conf, token=None, redactor=None, log_path=None, on_list_changed=None, home=None,
                 forwarder=None):
        self.name = name
        self.conf = conf
        self.token = token
        self.forwarder = forwarder                       # the service's forwarder, armed only while the pin matches
        self.stand_in = stand_in(token) if token else None
        self.redactor = redactor
        self.log_path = log_path
        self.on_list_changed = on_list_changed
        # a server with a user of its own has only the home its config names (its own folder), never one in the
        # broker's state, which it can't reach
        self.home = conf.get("home") if conf.get("user") else home
        self.proc = None
        self.binary_sha256 = None
        self.files_sha256 = {}
        self.tools = None
        self.server_info = None
        self._next = 0
        self._pending = {}
        self._mu = threading.Lock()
        self._write_mu = threading.Lock()
        self.alive = False
        self.stopping = False
        self.list_gen = 0                                # how many times the server said its list changed
        self.tools_gen = 0                               # list_gen when self.tools was listed
        self._gen_mu = threading.Lock()
        self._recheck_mu = threading.Lock()
        self._rechecking = False
        self._again = False
        self.label = "login:%s#%d" % (name, next(_LABELS))
        self._readers = 0
        self._readers_mu = threading.Lock()
        self.reaped = threading.Event()                  # the child is dead and its readers stopped

    def _hold(self):
        if self.redactor is not None and self.token:
            self.redactor.hold(self.label, self.token)

    def login(self):
        """The real login now, for the forwarder: the store's, as the broker opened it."""
        return self.token

    def _release(self):
        if self.forwarder is not None:
            self.forwarder.disarm(self.stand_in)        # only if still armed for this server, never its successor
        if self.redactor is not None:
            self.redactor.drop(self.label)
        self.reaped.set()

    def _reader_done(self):
        """The last of the two readers to stop: the child is made sure dead, and only then is its login let go."""
        with self._readers_mu:
            self._readers -= 1
            last = self._readers == 0
        if not last:
            return
        p = self.proc
        if p is not None:
            if p.poll() is None:
                try:
                    os.killpg(p.pid, 9)
                except OSError:
                    pass
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                return                                   # never let go while it may still run
        self._release()

    # ------------------------------------------------------------------ start and stop
    def run_as(self):
        """{} to run the child as the broker's own user, or the uid and gid of its own user (J5 item 4). StartError
        for a user that isn't a dedicated server user (J6 item 9): one that isn't a user here; root (uid or group 0);
        the broker's own; one DEPLOY names for another role (the agent's, the daemon's, the standby's, the broker's:
        NOT_SERVER_USERS); one with a login shell; one whose home isn't the folder its config names (`home`); or one
        in any group but its own, or whose group another user shares. Never run as one of those in its place. And
        with no user, StartError while the broker holds any capability as a user that isn't root (its unit's): the
        server would run as the broker's user, which reads every login (J6 item 8)."""
        name = self.conf.get("user")
        if not name:
            caps = broker_capabilities()
            if os.geteuid() != 0 and any(caps.get(k) for k in ("CapEff", "CapPrm", "CapAmb")):
                raise StartError("%s has no user of its own, and the broker holds capabilities (its unit's): it would "
                                 "run as the broker's user, which reads every login. Give it a user and a home "
                                 "(DEPLOY.md)" % self.name)
            return {}
        try:
            pw = pwd.getpwnam(name)
        except KeyError:
            raise StartError("%s's user %s isn't a user on this machine" % (self.name, name))

        def no(why):
            return StartError("%s's user %s %s: a server runs as a user of its own, made for it (DEPLOY.md), which "
                              "can't read the broker's state" % (self.name, name, why))
        if pw.pw_uid == 0 or pw.pw_gid == 0:
            raise no("is root, or in root's group")
        if pw.pw_uid in (os.geteuid(), os.getuid()):
            raise no("is the broker's own")
        if name in NOT_SERVER_USERS:
            raise no("is one DEPLOY.md names for another role (the agent's, the daemon's, the standby's or the "
                     "broker's)")
        if pw.pw_shell not in NO_LOGIN_SHELLS:
            raise no("has a login shell (%s), not %s" % (pw.pw_shell, NO_LOGIN_SHELLS[0]))
        home = self.conf.get("home")
        if not home or os.path.normpath(pw.pw_dir) != os.path.normpath(home):
            raise no("has the home %s, not the folder its config names (%s)" % (pw.pw_dir, home or "none"))
        import stat
        try:
            st = os.stat(home)
        except OSError as e:
            raise no("has the home %s, which isn't there (%s)" % (home, e.strerror))
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != pw.pw_uid or st.st_mode & 0o077:
            # a folder made for it (install -d -m 0700 -o USER): not one another user owns, or can read, enter or
            # write in, so nothing a server keeps there is the agent's to read (outside review L4)
            raise no("has the home %s, which isn't a folder of its own that only it can read and write in (install -d "
                     "-m 0700, DEPLOY.md)" % home)
        try:
            groups = os.getgrouplist(name, pw.pw_gid)
        except OSError:
            groups = None
        import grp
        try:
            members = grp.getgrgid(pw.pw_gid).gr_mem
        except KeyError:
            members = []
        sharing = [p.pw_name for p in pwd.getpwall() if p.pw_gid == pw.pw_gid and p.pw_name != name]
        if groups is None or set(groups) != {pw.pw_gid} or set(members) - {name} or sharing:
            raise no("is in a group that isn't its own alone")
        return {"uid": pw.pw_uid, "gid": pw.pw_gid}

    def start(self, timeout=30):
        cmd = self.conf["command"]
        if not os.path.isabs(cmd):
            raise StartError("%s's command isn't an absolute path" % self.name)
        who = self.run_as()
        try:
            fd = os.open(cmd, os.O_RDONLY)
        except OSError as e:
            raise StartError("%s's program can't be opened (%s)" % (self.name, e.strerror))
        try:
            self.binary_sha256 = _fd_sha256(fd)
            self.files_sha256 = {}
            for p in self.conf.get("pin_files") or []:
                self.files_sha256[p] = file_sha256(p)
            env = dict(BASE_ENV)
            if self.home:
                env["HOME"] = self.home
            env.update(self.conf.get("env") or {})
            # the login goes only to the program, files and map the owner pinned: checked here, on the open file that
            # is then run, before the server starts (J8 GEN-M1). trust: None (no check: pin's own start, which never
            # has the login), False (never pinned, or its map isn't the pinned one), or the pin. Anything else gets a
            # stand-in of the login's shape, so the server can still start and list its tools for the owner to read,
            # and its calls are refused (its pin doesn't match)
            t = self.trust
            self.withheld = t is False or (isinstance(t, dict) and (
                t.get("binary") != self.binary_sha256 or (t.get("files") or {}) != self.files_sha256 or
                t.get("launch_sha256") != launch_sha256(self.conf)))
            # never the login itself: its stand-in, always; the forwarder adds the login for this server's requests
            # only while it isn't withheld
            if self.token is not None and self.conf.get("token_env"):
                env[self.conf["token_env"]] = self.stand_in
            if self.forwarder is not None:
                env[FORWARD_ENV[self.forwarder.service]] = self.forwarder.base()
                if self.token is not None and self.trust is not None and not self.withheld:   # never at pin's start
                    self.forwarder.arm(self.stand_in, self.login)
                else:
                    self.forwarder.disarm()
            self._hold()                                 # held before the child can say anything
            parent = os.getpid()
            # the child says why it stopped before the server ran on this pipe (closed in it when the server runs);
            # its folder is entered in the child after the user change, never by subprocess before it (J6 item 3)
            rfd, wfd = os.pipe()
            try:
                self.proc = subprocess.Popen([cmd] + list(self.conf.get("args") or []),
                                             executable="/proc/self/fd/%d" % fd, pass_fds=(fd,),
                                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                             env=env, cwd=None, close_fds=True, start_new_session=True,
                                             preexec_fn=lambda: _child(who, self.home, parent, wfd))
            except (OSError, subprocess.SubprocessError) as e:
                os.close(wfd)
                wfd = None
                said = b""
                try:
                    said = os.read(rfd, 1000)
                except OSError:
                    pass
                stage, _, why = said.decode("utf-8", "replace").partition("\n")
                raise _StartFailed(stage, why, e)
            finally:
                if wfd is not None:
                    os.close(wfd)
                os.close(rfd)
        except _StartFailed as f:
            self._release()
            e = f.cause
            user = self.conf.get("user")
            if f.stage == "user":
                raise StartError("%s didn't start as its user %s: %s; its unit gives the broker CAP_SETUID and "
                                 "CAP_SETGID (DEPLOY.md)" % (self.name, user, f.why))
            if f.stage == "home":
                raise StartError("%s didn't start: %s; it is its user's own folder (install -d -m 0700 -o %s), and "
                                 "the broker enters it as that user" % (self.name, f.why, user or "ITS-USER"))
            if f.stage in ("capabilities", "parent"):
                raise StartError("%s didn't start: %s" % (self.name, f.why))
            if who and isinstance(e, PermissionError):
                raise StartError("%s didn't start as its user %s: that user can't run its program (%s)" % (
                    self.name, user, e.strerror or e))
            raise StartError("%s didn't start (%s)" % (self.name, getattr(e, "strerror", None) or f.why or
                                                        type(e).__name__))
        except OSError as e:
            if self.proc is None:
                self._release()
            raise StartError("%s didn't start (%s)" % (self.name, e.strerror or type(e).__name__))
        finally:
            os.close(fd)
        self.alive = True
        self._readers = 2
        threading.Thread(target=self._read, daemon=True, name="up-%s-out" % self.name).start()
        threading.Thread(target=self._errs, daemon=True, name="up-%s-err" % self.name).start()
        try:
            init = self.request("initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                               "clientInfo": {"name": "trigpoint-broker", "version": "0.1.0"}}, timeout)
            self.server_info = init.get("serverInfo") if isinstance(init, dict) else None
            self.notify("notifications/initialized")
            gen = self.list_gen
            self.tools = self.list_tools(timeout)
            self.tools_gen = gen
        except UpstreamError as e:
            self.stop("it didn't start")
            raise StartError("%s didn't start as an MCP server (%s)" % (self.name, e))
        return self

    def stop(self, why="the server restarted"):
        """Stop the child: what it answers from now on is dropped, and every call waiting on it fails with why."""
        self.stopping = True
        self.alive = False
        self._fail_all(why)
        p = self.proc
        if p is None:
            return
        try:
            p.stdin.close()
        except Exception:
            pass
        try:
            p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(p.pid, 9)
            except OSError:
                try:
                    p.kill()                             # a child of another user: CAP_KILL (DEPLOY.md)
                except OSError:
                    pass
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        self._fail_all(why)

    # ------------------------------------------------------------------ the server's tool list
    def list_changed_seen(self):
        """The server said its tool list changed: list_gen moves now, and a re-check runs (one at a time)."""
        with self._gen_mu:
            self.list_gen += 1
        self.kick()

    def kick(self):
        """A re-check of the tool list, unless one runs already (which checks again when it sees list_gen moved).
        The broker kicks one too when the list moved before it took the server on (J2 item 2)."""
        if not self.on_list_changed or self.stopping:
            return
        with self._recheck_mu:
            if self._rechecking:
                self._again = True                       # the running one goes round once more
                return
            self._rechecking = True
        threading.Thread(target=self._recheck, daemon=True, name="up-%s-list" % self.name).start()

    def _recheck(self):
        while True:
            with self._recheck_mu:
                self._again = False
            gen = self.list_gen
            try:
                self.on_list_changed(self, gen)
            except Exception:
                pass
            with self._recheck_mu:
                if self.list_gen == gen and not self._again or self.stopping or not self.alive:
                    self._rechecking = False
                    return

    # ------------------------------------------------------------------ JSON-RPC
    def _send(self, msg, expect_gen=None, before=None):
        # strict JSON only, never nested past what a call's input may be: a line the server can't read ends its
        # session for every agent (J5 item 1). The broker refuses such an input before the daemon is asked; this is
        # the last look, for any line
        why = strict_problem(msg, ARGS_DEPTH + ENVELOPE_DEPTH)
        if why:
            raise Unwritable("the line %s, so it wasn't written to the server" % why)
        try:
            data = (json.dumps(msg, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode(
                "utf-8", "surrogatepass")
        except (ValueError, TypeError, RecursionError):
            raise Unwritable("the line isn't strict JSON, so it wasn't written to the server")
        with self._write_mu:
            if not self.alive or self.proc is None:
                raise NotSent("the server isn't running")
            if expect_gen is not None:
                with self._gen_mu:
                    if self.list_gen != expect_gen:
                        raise ListMoved("its tool list changed since the call was judged")
            if before is not None:
                before()                                 # the last look before it is written (J4 item 2): may raise
            try:
                stdin = self.proc.stdin
                if hasattr(stdin, "fileno"):
                    self._write_all(stdin.fileno(), data)
                else:                                    # a stand-in pipe (the tests'): no descriptor to wait on
                    stdin.write(data)
                    stdin.flush()
            except TimeoutError:
                # a server that stopped reading its input would hold the write lock, and every call behind it, for
                # good: it is stopped (the watch starts it again), and the call may have reached it in part (J8 low
                # GEN-L5). Marked not running at once, so a call queued behind this one isn't sent, and is told so
                # (stopped, never counted as run), rather than waiting its own 30 seconds (J9 low FR-L4)
                self.alive = False
                threading.Thread(target=self.stop, args=("the server stopped reading its input",), daemon=True,
                                 name="stop-stuck").start()
                raise UpstreamError("the server stopped reading its input for %d seconds, so it was restarted" %
                                    self.WRITE_TIMEOUT_S)
            except (OSError, ValueError):
                raise UpstreamError("the server isn't running")

    WRITE_TIMEOUT_S = 30         # how long a line may take to be taken by the server

    def _write_all(self, fd, data):
        """Write the whole line to the server's input, within WRITE_TIMEOUT_S: TimeoutError if it takes no more in
        that time."""
        import select
        # a copy of the descriptor: stop() may close the server's input meanwhile, and its number could then be taken
        # by another file, which would get the rest of the line (J9 low GEN-L3)
        fd = os.dup(fd)
        try:
            self._write_fd(fd, data, select)
        finally:
            os.close(fd)

    def _write_fd(self, fd, data, select):
        os.set_blocking(fd, False)
        end = time.monotonic() + self.WRITE_TIMEOUT_S
        view = memoryview(data)
        while view:
            left = end - time.monotonic()
            if left <= 0:
                raise TimeoutError()
            _, w, _ = select.select([], [fd], [], min(left, 1.0))
            if not w:
                continue
            try:
                n = os.write(fd, view)
            except BlockingIOError:
                continue
            view = view[n:]

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)

    def request(self, method, params=None, timeout=120, expect_gen=None, before=None):
        with self._mu:
            self._next += 1
            rid = self._next
            q = queue.Queue(1)
            self._pending[rid] = q
        msg = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        try:
            self._send(msg, expect_gen, before)
            try:
                out = q.get(timeout=timeout)
            except queue.Empty:
                try:
                    self.notify("notifications/cancelled", {"requestId": rid, "reason": "timed out"})
                except UpstreamError:
                    pass
                raise UpstreamError("the server didn't answer in %d s" % timeout)
        finally:
            with self._mu:
                self._pending.pop(rid, None)
        if self.stopping and "error" not in out:
            raise UpstreamError("the server restarted")  # an answer from a child being stopped is never passed on
        if "error" in out:
            e = out["error"] if isinstance(out["error"], dict) else {}
            m = e.get("message")
            if isinstance(m, (dict, list)):
                # kept as it came, as structure only (J23 G-L1, J24 F-L1): never str()'d, and never written into the
                # text line too, where the redactor would read it as text rather than as the structure it is
                try:
                    size = len(json.dumps(m, ensure_ascii=False))
                except (ValueError, TypeError, RecursionError):
                    size = None
                if size is None or size > ERROR_DETAIL_MAX:
                    raise UpstreamError("an error whose message is structured and too large (or odd) to pass on")
                err = UpstreamError("an error whose message is structured: it is in structuredContent.error")
                err.detail = m
                raise err
            raise UpstreamError(str(m or "an error with no message")[:4000])
        return out.get("result")

    def _unread(self, line, why):
        """A line not read (weighed past what is read): the call it answers, found by an id in it that one of this
        server's calls waits on, gets an error saying why, rather than waiting out its time."""
        import re
        if isinstance(line, str):
            line = line.encode("utf-8", "surrogatepass")
        with self._mu:
            pending = dict(self._pending)
        for m in re.finditer(rb'"id"\s*:\s*(\d{1,18})\b', line[:1 << 20] + line[-(1 << 20):]):
            q = pending.get(int(m.group(1)))
            if q is not None:
                try:
                    q.put_nowait({"error": {"message": why}})
                except queue.Full:
                    pass
                return

    def list_tools(self, timeout=30):
        tools, cursor, w = [], None, 0
        for _ in range(100):
            res = self.request("tools/list", {"cursor": cursor} if cursor else {}, timeout)
            if not isinstance(res, dict) or not isinstance(res.get("tools"), list):
                raise UpstreamError("its tools/list answer isn't a list of tools")
            w += weight(res["tools"])
            if w > TOOLS_MAX_MB << 20:
                # every page weighed, all of them together bounded: a list is read and scrubbed at each start, and
                # a server taken over could list without end (J29 BX-L1)
                raise UpstreamError("its tools/list answer weighs more than the broker reads (%d MB to read at most)"
                                    % TOOLS_MAX_MB)
            tools.extend(t for t in res["tools"] if isinstance(t, dict))
            cursor = res.get("nextCursor")
            if not cursor:
                return tools
        raise UpstreamError("its tools/list answer has more than 100 pages")

    def call(self, tool, arguments, timeout=120, expect_gen=None, before=None):
        """before: called right before the call is written (with the write lock held), so a look made then holds when
        it goes out; an exception it raises leaves the call unsent."""
        return self.request("tools/call", {"name": tool, "arguments": arguments}, timeout, expect_gen, before)

    def _fail_all(self, why):
        with self._mu:
            pend, self._pending = self._pending, {}
        for q in pend.values():
            try:
                q.put_nowait({"error": {"message": why}})
            except queue.Full:
                pass

    def _read(self):
        out = self.proc.stdout
        try:
            while True:
                line = out.readline(LINE_MAX + 1)
                if not line:
                    break
                if len(line) > LINE_MAX:
                    self._log("a message over %d bytes; the server is stopped" % LINE_MAX)
                    break
                # weighed before it is read, as every JSON the broker reads is (J29 BX-M1): a line holding more values
                # or nested deeper than any answer is read is never made into values; the call it answers is told why
                text = utf8(line)
                if text is None:
                    # JSON-RPC is UTF-8: a line that isn't is never counted or read (J30 G-M1, F-L3)
                    why = "its answer isn't UTF-8, so it was withheld unread"
                    self._log("the broker: a line of %d bytes: %s" % (len(line), why), scrub=False)
                    self._unread(line, why)
                    continue
                line = text
                values, depth = count_raw(line, LINE_MAX_VALUES, LINE_MAX_DEPTH)
                if depth is None or depth > LINE_MAX_DEPTH:
                    why = ("its answer holds more than %d values (each string, key, number and container), more than "
                           "the broker reads, so it was withheld unread" % LINE_MAX_VALUES if depth is None else
                           "its answer nests deeper than %d levels, so it was withheld unread" % LINE_MAX_DEPTH)
                    self._log("the broker: a line of %d bytes: %s" % (len(line), why), scrub=False)
                    self._unread(line, why)
                    continue
                try:
                    msg = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                if not isinstance(msg, dict):
                    continue
                if self.stopping:
                    continue                             # a child being stopped: nothing it says is taken
                mid = msg.get("id")
                if "id" in msg and (isinstance(mid, bool) or not isinstance(mid, (str, int, float, type(None)))):
                    # JSON-RPC's ids are strings or numbers: a list or an object as an id is refused, and the reader
                    # goes on (J17 generalist L3: it ended the reader, and the server restarted)
                    note = "%s sent a message whose id isn't a string or a number: refused" % self.name
                    self._log("the broker: " + note)
                    if not self.__dict__.get("_badid_said"):
                        # the journal once for this server's run (as the broker's say() does), never once a message:
                        # a server taken over could flood it (J18 generalist L5); its own log has each, bounded
                        self._badid_said = True
                        try:
                            sys.stderr.write("trigpoint-broker: %s (said once; its log upstream-%s.log has each)\n"
                                             % (note, self.name))
                            sys.stderr.flush()
                        except (OSError, ValueError):
                            pass
                    continue
                if "id" in msg and ("result" in msg or "error" in msg) and "method" not in msg:
                    with self._mu:
                        q = self._pending.get(msg["id"])
                    if q is not None:
                        try:
                            q.put_nowait(msg)
                        except queue.Full:
                            pass
                elif msg.get("method") == "notifications/tools/list_changed":
                    self.list_changed_seen()
                elif "id" in msg and "method" in msg:
                    # the server asks the broker something (sampling, roots, elicitation): the broker offers none
                    try:
                        self._send({"jsonrpc": "2.0", "id": msg["id"],
                                    "error": {"code": -32601, "message": "the broker offers no client features"}})
                    except Unwritable:
                        continue                         # an id that isn't strict JSON: not answered
                    except UpstreamError:
                        break
        except (OSError, ValueError):
            pass
        finally:
            self.alive = False
            self._fail_all("the server restarted" if self.stopping else "the server stopped")
            p = self.proc
            if p is not None and p.poll() is None:
                try:
                    os.killpg(p.pid, 9)
                except OSError:
                    pass
            self._reader_done()

    ERR_SCRUB_S = 5.0              # CPU a minute this server's stderr may take to scrub; past it, lines are dropped,
    ERR_WINDOW_S = 60.0            # counted, never logged raw (J28 box BX-L2)

    def _errs(self):
        window, spent, dropped = time.monotonic(), 0.0, 0
        try:
            f = self.proc.stderr
            rest = False                                 # in the rest of a line longer than a piece: not logged
            while True:
                piece = f.readline(ERR_LINE_MAX)
                if not piece:
                    break
                if time.monotonic() - window >= self.ERR_WINDOW_S:
                    if dropped:
                        self._log("(%d lines of this server's stderr dropped: scrubbing them would have taken more "
                                  "than %g s of CPU a minute)" % (dropped, self.ERR_SCRUB_S), scrub=False)
                    window, spent, dropped = time.monotonic(), 0.0, 0
                if not rest:
                    if spent >= self.ERR_SCRUB_S:
                        dropped += 1                     # still read, so the server never blocks on its stderr
                    else:
                        t = time.thread_time()
                        # scrubbed within what is left of the minute's budget, so one piece can't take more (J29)
                        self._log(piece.decode("utf-8", "replace").rstrip("\n"), allow=self.ERR_SCRUB_S - spent)
                        spent += time.thread_time() - t
                rest = not piece.endswith(b"\n")
            if dropped:
                self._log("(%d lines of this server's stderr dropped: scrubbing them would have taken more than %g s "
                          "of CPU a minute)" % (dropped, self.ERR_SCRUB_S), scrub=False)
        except (OSError, ValueError):
            pass
        finally:
            self._reader_done()

    def _log(self, text, scrub=True, allow=None):
        if not self.log_path:
            return
        if self.redactor is not None and scrub:
            # scrubbed whole, with this child's own login looked for whatever is held now, then cut short; past its
            # allowance, the line is the redactor's mark alone
            text, _ = self.redactor.scrub_str(text, also=(self.token,) if self.token else (), allow=allow)
        text = text[:4000]
        line = "%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), text)
        try:
            # past LOG_MAX it moves to upstream-NAME.log.1 (one older file kept) and starts again, as events.jsonl
            # does: bounded, and the newest lines are always there (J8 low BX-L13)
            if os.path.getsize(self.log_path) + len(line) > self.LOG_MAX:
                os.replace(self.log_path, self.log_path + ".1")
        except OSError:
            pass
        try:
            fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(line)
        except OSError:
            pass
