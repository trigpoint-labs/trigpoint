# SPDX-License-Identifier: Apache-2.0
"""A seccomp filter the broker sets on itself at start (joint review J6 item 7), with the standard library only (ctypes
and prctl): it bounds what its unit's CAP_SETUID and CAP_SETGID let it do, so a broker taken over can't become root or
another service's user with them.

Under the filter, for the broker and every process it starts (a filter is kept across fork and exec, and can't be
taken off):
  - setuid, setgid, setreuid, setregid, setresuid, setresgid, setfsuid and setfsgid take only the broker's own ids
    and the ids of the configured servers' users (and -1, "unchanged"); any other id fails with EPERM. A configured
    user the broker wouldn't run a server as (not a dedicated server user: Upstream.run_as) stops it starting, so its
    ids are never in the filter (J7 item 4);
  - setgroups takes only an empty list (a server runs with no extra groups);
  - unshare and clone can't make a user namespace (in one, CAP_SETUID's mapping of ids would reach root's files),
    setns is refused, and clone3 answers "not here" (ENOSYS: its flags can't be looked at, and the C library falls
    back to clone);
  - a system call from another ABI (32-bit, x32) fails with EPERM.
Everything else is allowed. It is set with no_new_privs (the unit sets it too) and on every thread at once (TSYNC).

The capabilities stay in the unit: the filter, not the unit, bounds them. CAP_SETUID's other use, a forged sender in
SCM_CREDENTIALS on a Unix socket, isn't a system call's number or flag a filter can see: the unit keeps the broker
from /run/systemd and /run/dbus and from Unix sockets (DEPLOY.md). CAP_KILL still reaches any process.

Set only where it bounds something: a broker that isn't root and holds CAP_SETUID or CAP_SETGID. Root needs no
capability to be root, so nothing would be bounded; a broker without them can't change user at all. Where it should be
set and can't be (no seccomp, a machine it doesn't know), the broker refuses to start."""
import ctypes
import os
import platform
import struct

ALLOW = 0x7FFF0000
ERRNO = 0x00050000
EPERM, ENOSYS = 1, 38
CLONE_NEWUSER = 0x10000000
UNCHANGED = 0xFFFFFFFF                                   # (uid_t)-1
CAP_SETGID, CAP_SETUID = 6, 7
F_NOTIFY = 1026

LD, JEQ, JGE, JSET, RET = 0x20, 0x15, 0x35, 0x45, 0x06   # BPF_LD|W|ABS, BPF_JMP|JEQ|K, JGE, JSET, BPF_RET|K

# (audit arch, system call numbers, the x32 bit or None)
MACHINES = {
    "x86_64": (0xC000003E, {"setuid": 105, "setgid": 106, "setreuid": 113, "setregid": 114, "setgroups": 116,
                            "setresuid": 117, "setresgid": 119, "setfsuid": 122, "setfsgid": 123, "unshare": 272,
                            "clone": 56, "clone3": 435, "setns": 308, "seccomp": 317, "fcntl": 72}, 0x40000000),
    "aarch64": (0xC00000B7, {"setuid": 146, "setgid": 144, "setreuid": 145, "setregid": 143, "setgroups": 159,
                             "setresuid": 147, "setresgid": 149, "setfsuid": 151, "setfsgid": 152, "unshare": 97,
                             "clone": 220, "clone3": 435, "setns": 268, "seccomp": 277, "fcntl": 25}, None),
}
# which arguments of each call are ids
UID_ARGS = {"setuid": 1, "setreuid": 2, "setresuid": 3, "setfsuid": 1}
GID_ARGS = {"setgid": 1, "setregid": 2, "setresgid": 3, "setfsgid": 1}


class ConfineError(Exception):
    """The filter should be set and can't be: the broker doesn't start."""


def program(machine, uids, gids):
    """The filter, as a list of (code, jt, jf, k). Each check returns where it ends, so every jump is short."""
    arch, nr, x32 = MACHINES[machine]
    p = []

    def ins(code, k, jt=0, jf=0):
        p.append((code, jt, jf, k & 0xFFFFFFFF))

    def ids_block(n_args, allowed):
        vals = sorted(set(allowed) | {UNCHANGED})
        out = []
        for i in range(n_args):
            out.append((LD, 0, 0, 16 + 8 * i))           # the low word of argument i: an id is 32 bits
            for j, v in enumerate(vals):
                out.append((JEQ, len(vals) - j, 0, v))
            out.append((RET, 0, 0, ERRNO | EPERM))
        out.append((RET, 0, 0, ALLOW))
        return out
    blocks = []
    for name, n in sorted(UID_ARGS.items()):
        blocks.append((nr[name], ids_block(n, uids)))
    for name, n in sorted(GID_ARGS.items()):
        blocks.append((nr[name], ids_block(n, gids)))
    blocks.append((nr["setgroups"], [(LD, 0, 0, 16), (JEQ, 1, 0, 0), (RET, 0, 0, ERRNO | EPERM), (RET, 0, 0, ALLOW)]))
    no_userns = [(LD, 0, 0, 16), (JSET, 0, 1, CLONE_NEWUSER), (RET, 0, 0, ERRNO | EPERM), (RET, 0, 0, ALLOW)]
    blocks.append((nr["unshare"], list(no_userns)))
    blocks.append((nr["clone"], list(no_userns)))
    blocks.append((nr["clone3"], [(RET, 0, 0, ERRNO | ENOSYS)]))
    blocks.append((nr["setns"], [(RET, 0, 0, ERRNO | EPERM)]))
    # fcntl(fd, F_NOTIFY, ...), dnotify: told each time a process of another unit opens a file in a folder both see, a
    # channel with no packet and no write; every other fcntl runs (box J18 BX-L1; the agent's agent-watch sets the same)
    blocks.append((nr["fcntl"], [(LD, 0, 0, 24), (JEQ, 0, 1, F_NOTIFY), (RET, 0, 0, ERRNO | EPERM), (RET, 0, 0, ALLOW)]))
    ins(LD, 4)                                           # the arch
    ins(JEQ, arch, 1, 0)
    ins(RET, ERRNO | EPERM)
    ins(LD, 0)                                           # the call's number
    if x32 is not None:
        ins(JGE, x32, 0, 1)
        ins(RET, ERRNO | EPERM)
    for number, block in blocks:
        if len(block) > 255:
            raise ConfineError("too many server users for one filter")
        ins(JEQ, number, 0, len(block))
        p.extend(block)
    ins(RET, ALLOW)
    return p


def holds_setid():
    """True if this process holds CAP_SETUID or CAP_SETGID in any set it could use (effective, permitted, ambient)."""
    try:
        with open("/proc/self/status") as f:
            caps = {k: int(v.strip(), 16) for k, v in (line.split(":", 1) for line in f if ":" in line)
                    if k in ("CapEff", "CapPrm", "CapAmb")}
    except (OSError, ValueError):
        return True                                      # can't tell: taken as holding them
    mask = (1 << CAP_SETUID) | (1 << CAP_SETGID)
    return any(v & mask for v in caps.values())


def server_ids(config):
    """(uids, gids): this process's own and those of the configured servers' users, each one a server is run as:
    taken only from a user the broker would run its server as (Upstream.run_as: a dedicated server user, with its
    own home and group). ConfineError for a configured user it wouldn't: the filter would let the broker take that
    user's ids, so it doesn't start (J7 item 4)."""
    from .upstream import StartError, Upstream
    uids = set(os.getresuid())
    gids = set(os.getresgid())
    for name, u in sorted((config.get("upstreams") or {}).items()):
        if not isinstance(u, dict) or not u.get("user"):
            continue
        try:
            who = Upstream(name, u).run_as()
        except StartError as e:
            raise ConfineError("%s (the filter takes only the ids of users servers run as)" % e)
        uids.add(who["uid"])
        gids.add(who["gid"])
    return sorted(uids), sorted(gids)


def set_filter(uids, gids):
    """Set the filter on every thread of this process (no_new_privs first). ConfineError if it can't be."""
    machine = platform.machine()
    if machine not in MACHINES:
        raise ConfineError("the broker knows no seccomp filter for %s" % machine)
    if 0 in uids or 0 in gids:
        raise ConfineError("root's ids are never a server's")
    prog = program(machine, uids, gids)
    buf = b"".join(struct.pack("<HBBI", *x) for x in prog)
    filt = ctypes.create_string_buffer(buf, len(buf))
    fprog = struct.pack("<HxxxxxxQ", len(prog), ctypes.addressof(filt))
    fbuf = ctypes.create_string_buffer(fprog, len(fprog))
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    if libc.prctl(38, 1, 0, 0, 0) != 0:                  # PR_SET_NO_NEW_PRIVS
        raise ConfineError("no_new_privs couldn't be set (errno %d)" % ctypes.get_errno())
    # seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog): every thread, or none
    r = libc.syscall(ctypes.c_long(MACHINES[machine][1]["seccomp"]), ctypes.c_long(1), ctypes.c_long(1),
                     ctypes.c_void_p(ctypes.addressof(fbuf)))
    if r != 0:
        raise ConfineError("the seccomp filter couldn't be set (%s)" % (
            "a thread couldn't take it" if r > 0 else "errno %d" % ctypes.get_errno()))


def confine(config):
    """At the start of serve and pin: set the filter where it bounds something (not root, and CAP_SETUID or
    CAP_SETGID held). Returns True if it was set, False if there was nothing to bound; ConfineError if it should
    be and can't be."""
    if os.geteuid() == 0 or not holds_setid():
        return False
    uids, gids = server_ids(config)
    set_filter(uids, gids)
    return True
