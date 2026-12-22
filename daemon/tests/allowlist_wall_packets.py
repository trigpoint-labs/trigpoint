# SPDX-License-Identifier: Apache-2.0
"""Real packets through a wall's rows (outside review round 1, M2), run as root inside a network namespace of its own
(`unshare -n`), never this machine's: python3 -I allowlist_wall_packets.py WALL.nft PORTS AGENT EGRESS OTHER.

It brings up the namespace's loopback and a TUN device with the default route (an outside address there takes the SYN
and answers nothing; set up with the kernel's ioctls, so no `ip` command is needed), lets any user bind a port under
1024 (the namespace's own sysctl), loads the wall, and listens on 127.0.0.1 at each of PORTS (788's listener is the
egress user's own socket, so its answers to the agent are that user's packets, as the proxy's are). Then, for each of
the three users, it connects to each port, to an outside address and to a cloud's metadata address, plainly and again
from source port 788 (the trick a proxy's user could play if a row let its packets out by that port), and prints one
JSON object: {"USER plain|sport788 DEST": "ok" (connected) | "dropped" (no answer: to a port here, where something
listens, only a drop does that; to the outside address, no SYN reached the TUN device) | "out" (the SYN reached the
TUN device: let out) | "ECONNREFUSED" (rejected) | another errno's name (EPERM: a drop reported at once)}."""
import ctypes
import errno
import fcntl
import json
import os
import pwd
import socket
import struct
import subprocess
import sys
import time

OUTSIDE = {"outside": "8.8.8.8", "metadata": "168.63.129.16"}     # a public address; a cloud's metadata address
TUN = "tpw0"
TUN_ADDR = "10.9.9.1"


def sh(*cmd):
    subprocess.run(cmd, check=True, capture_output=True, timeout=30)


def ifreq(name, rest=b""):
    return struct.pack("16s", name.encode()) + rest.ljust(24, b"\0")


def sin(addr):
    return struct.pack("HH4s8x", socket.AF_INET, 0, socket.inet_aton(addr))


def up(s, name):
    flags = struct.unpack_from("h", fcntl.ioctl(s, 0x8913, ifreq(name)), 16)[0]       # SIOCGIFFLAGS
    fcntl.ioctl(s, 0x8914, ifreq(name, struct.pack("h", flags | 1)))                  # SIOCSIFFLAGS, IFF_UP


class RtEntry(ctypes.Structure):
    _fields_ = [("pad1", ctypes.c_ulong), ("dst", ctypes.c_char * 16), ("gateway", ctypes.c_char * 16),
                ("genmask", ctypes.c_char * 16), ("flags", ctypes.c_ushort), ("pad2", ctypes.c_short),
                ("pad3", ctypes.c_ulong), ("pad4", ctypes.c_void_p), ("metric", ctypes.c_short),
                ("dev", ctypes.c_char_p), ("mtu", ctypes.c_ulong), ("window", ctypes.c_ulong),
                ("irtt", ctypes.c_ushort)]


def network():
    """The loopback up; a TUN device (its fd kept open, read by no one) with an address and the default route."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    up(s, "lo")
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, 0x400454ca, ifreq(TUN, struct.pack("H", 0x0001 | 0x1000)))       # TUNSETIFF, IFF_TUN|IFF_NO_PI
    fcntl.ioctl(s, 0x8916, ifreq(TUN, sin(TUN_ADDR)))                                  # SIOCSIFADDR
    fcntl.ioctl(s, 0x891c, ifreq(TUN, sin(socket.inet_ntoa(struct.pack("!I", 0xFFFFFF00)))))                          # SIOCSIFNETMASK
    up(s, TUN)
    rt = RtEntry()
    rt.dst, rt.genmask = sin("0.0.0.0"), sin("0.0.0.0")
    rt.flags = 1                                                                       # RTF_UP
    rt.dev = TUN.encode()
    fcntl.ioctl(s, 0x890B, bytes(memoryview(rt)))                                      # SIOCADDRT (the bytes copy
    os.set_blocking(fd, False)                                                         # keeps rt.dev's pointer)
    return fd


def reached(fd, dest):
    """Whether any IPv4 packet to dest came out of the TUN device since the last call (it reads them all)."""
    seen = False
    while True:
        try:
            pkt = os.read(fd, 65536)
        except BlockingIOError:
            return seen
        if len(pkt) >= 20 and pkt[0] >> 4 == 4 and pkt[16:20] == socket.inet_aton(dest):
            seen = True


def as_user(name, fn):
    """fn() in a child running as name; its return value (a string) comes back on a pipe."""
    pw = pwd.getpwnam(name)
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r)
            os.setgroups([])
            os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)
            out = fn()
        except BaseException as e:      # the child reports, never raises into the parent's code
            out = "child-error: %s" % type(e).__name__
        os.write(w, out.encode())
        os._exit(0)
    os.close(w)
    got = b""
    while True:
        b = os.read(r, 4096)
        if not b:
            break
        got += b
    os.close(r)
    os.waitpid(pid, 0)
    return got.decode()


def listen_as(name, port):
    """A listening socket owned by name, on 127.0.0.1:port, kept open in a child that sleeps."""
    pw = pwd.getpwnam(name)
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        os.setgroups([])
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        s.listen(128)
        os.write(w, b"up")
        os.close(w)
        time.sleep(600)
        os._exit(0)
    os.close(w)
    if os.read(r, 2) != b"up":
        raise SystemExit("the %s listener on %d didn't start" % (name, port))
    os.close(r)
    return pid


def attempt(dest, port, src):
    def fn():
        s = socket.socket()
        s.settimeout(1.0)
        try:
            if src:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind((src, 788))
            s.connect((dest, port))
            return "ok"
        except socket.timeout:
            return "timeout"
        except OSError as e:
            return errno.errorcode.get(e.errno, str(e.errno))
        finally:
            s.close()
    return fn


def main(wall, ports, agent, egress, other):
    ports = [int(p) for p in ports.split(",")]
    tun = network()
    with open("/proc/sys/net/ipv4/ip_unprivileged_port_start", "w") as f:
        f.write("0")
    sh("nft", "-f", wall)
    kids = []
    try:
        for p in ports:
            kids.append(listen_as(egress if p == 788 else "root", p))
        out = {}
        for k, user in enumerate((agent, egress, other), 1):
            for trick in ("plain", "sport788"):
                for p in ports:
                    src = "127.0.0.%d" % (k + 1) if trick == "sport788" else None
                    got = as_user(user, attempt("127.0.0.1", p, src))
                    out["%s %s %d" % (user, trick, p)] = "dropped" if got == "timeout" else got
                src = TUN_ADDR if trick == "sport788" else None
                for label, dest in OUTSIDE.items():
                    reached(tun, dest)
                    got = as_user(user, attempt(dest, 443, src))
                    if got == "timeout":
                        got = "out" if reached(tun, dest) else "dropped"
                    out["%s %s %s" % (user, trick, label)] = got
        print(json.dumps(out, sort_keys=True))
    finally:
        for pid in kids:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
        os.close(tun)


if __name__ == "__main__":
    main(*sys.argv[1:])
