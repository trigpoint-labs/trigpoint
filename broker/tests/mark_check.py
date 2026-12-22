# SPDX-License-Identifier: Apache-2.0
"""Run in a network namespace of its own (unshare -n), as root: the box's way of knowing a forwarder's caller (the
wall's mark, PREREG Amendment 6), with the kernel's own pieces. Brings the loopback up, sets
net.ipv4.tcp_fwmark_accept, loads a table that marks SERVER_UID's connections to the forwarder's port, starts a fake
service and a forwarder that serves that mark alone, then connects as SERVER_UID, as AGENT_UID and as root. Prints one
JSON line: what each got, and what the forwarder refused.

    unshare -n python3 -I mark_check.py SERVER_UID AGENT_UID"""
import fcntl
import json
import os
import socket
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

MARK, PORT, FAKE = 0x786, 19861, 19862


def lo_up():
    s = socket.socket()
    req = struct.pack("16sh", b"lo", 0)
    flags = struct.unpack("16sh", fcntl.ioctl(s, 0x8913, req))[1]               # SIOCGIFFLAGS
    fcntl.ioctl(s, 0x8914, struct.pack("16sh", b"lo", flags | 1))                # SIOCSIFFLAGS: IFF_UP
    s.close()


def as_user(uid, auth):
    code = ("import socket\ns=socket.create_connection(('127.0.0.1',%d),5)\n"
            "s.sendall(b'GET /api/v3/user HTTP/1.0\\r\\nAuthorization: Bearer %s\\r\\n\\r\\n')\n"
            "print(s.recv(100).split(b'\\r\\n')[0].decode())" % (PORT, auth))
    cmd = [sys.executable, "-I", "-c", code]
    if uid:
        cmd = ["setpriv", "--reuid", str(uid), "--regid", str(uid), "--clear-groups"] + cmd
    r = subprocess.run(cmd, capture_output=True, timeout=20)
    return (r.stdout or r.stderr).decode().strip()[:80]


def main():
    server, agent = int(sys.argv[1]), int(sys.argv[2])
    lo_up()
    with open("/proc/sys/net/ipv4/tcp_fwmark_accept", "w") as f:
        f.write("1\n")
    table = ("table inet tpmark {\n chain out {\n  type filter hook output priority 0; policy accept;\n"
             "  meta skuid %d ip daddr 127.0.0.1 tcp dport %d meta mark set %#x accept\n }\n}\n" % (server, PORT, MARK))
    subprocess.run(["nft", "-f", "-"], input=table.encode(), check=True)
    from test_login_out import FakeService
    from trigpoint_broker.forwarder import Forwarder
    from trigpoint_broker.upstream import stand_in
    import bkit
    login = bkit.canary_github()
    bkit.free_port = lambda: FAKE                                     # the fake service's port, in this namespace
    fake = FakeService(login)
    refused = []
    fwd = Forwarder("github", PORT, None, on_refused=lambda s, who: refused.append(who),
                    to=("127.0.0.1", fake.port), mark=MARK).start()
    si = stand_in(login)
    fwd.arm(si, lambda: login)
    out = {"server": as_user(server, si), "agent": as_user(agent, si), "root": as_user(0, si),
           "refused": refused, "reached": [g[3] == "Bearer " + login for g in fake.got]}
    print(json.dumps(out))


if __name__ == "__main__":
    main()
