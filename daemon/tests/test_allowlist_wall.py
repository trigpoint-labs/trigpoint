# SPDX-License-Identifier: Apache-2.0
"""AL23 (PREREG_ALLOWLIST_V1.md): the door's wall with the allowlist's rows, and its check. agent-wall-check passes the
new wall and fails the old one, one with 788 missing, and one with the egress proxy's rows missing or reordered: as
text always, and, as root with nft and unshare, loaded into a network namespace of its own (never this machine's),
with users that exist here standing in for agent and trigpoint-egress. The broker's wall, with the same rows, loads.

AL23 as amended (PREREG Amendment 1; round 1 review, M2): real packets through both walls' rows in a namespace of
their own (allowlist_wall_packets.py), from the agent's user, the proxy's user and another user, to each port on the
loopback, an outside address and a cloud's metadata address, plainly and from source port 788. The door wall's old row
(the proxy's answers let out by source port 788) is run too, to show the test sees the hole it closed."""
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TREE = os.path.dirname(os.path.dirname(HERE))
DOOR_WALL = os.path.join(TREE, "door", "deploy", "agent-wall.nft")
CHECK = os.path.join(TREE, "door", "deploy", "agent-wall-check")
BROKER_WALL = os.path.join(TREE, "broker", "deploy", "wall.nft")
ROOT_NFT = os.getuid() == 0 and shutil.which("nft") and shutil.which("unshare")
PACKETS = os.path.join(HERE, "allowlist_wall_packets.py")
TUN_OK = os.path.exists("/dev/net/tun")


def load_check():
    loader = importlib.machinery.SourceFileLoader("agent_wall_check", CHECK)
    spec = importlib.util.spec_from_loader("agent_wall_check", loader)
    m = importlib.util.module_from_spec(spec)
    loader.exec_module(m)
    return m


def stand_ins(text):
    """The wall with users that exist on this machine: nobody for the agent, daemon for the proxy's user."""
    return text.replace('"agent"', '"nobody"').replace('"trigpoint-egress"', '"daemon"')


def variants(text):
    lines = text.splitlines(True)
    old = "".join(ln for ln in lines if "trigpoint-egress" not in ln and "788" not in ln)
    no788 = "".join(ln for ln in lines if "tcp dport 788" not in ln)
    no_egress = "".join(ln for ln in lines if not ("trigpoint-egress" in ln and "53" in ln))
    i = next(k for k, ln in enumerate(lines) if 'skuid "trigpoint-egress" meta l4proto tcp accept' in ln)
    swapped = lines[:]
    swapped[i], swapped[i + 1] = swapped[i + 1], swapped[i]
    opened = text.replace("192.168.0.0/16, ", "")
    by_port = text.replace('oifname "lo" ct direction reply accept', 'oifname "lo" tcp sport 788 accept')
    metadata = text.replace("168.63.129.16, ", "")
    nat64 = text.replace("64:ff9b::/96, ", "")             # round 6 review, L5: each IPv4-carrying prefix required
    sixtofour = text.replace("2002::/16, ", "")
    teredo = text.replace("2001::/23, ", "2001::/32, ")    # all of 2001::/23, as the proxy refuses (round 7, N2)
    relay = text.replace("192.88.99.0/24, ", "")
    site = text.replace("fe80::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe80::/10, ff00::/8")
    orchid = text.replace("3fff::/20, ", "")
    srv6 = text.replace("5f00::/16, ", "")                  # round 8 review, L7
    dummy = text.replace("100::/63, ", "100::/64, ")
    return {"SRv6 opened": srv6, "the dummy prefix opened": dummy,"6to4 relay opened": relay, "site-local opened": site, "3fff::/20 opened": orchid,"old": old, "788 missing": no788, "a proxy row missing": no_egress, "proxy rows reordered":
            "".join(swapped), "a private range opened": opened, "answers let out by source port": by_port,
            "a metadata address opened": metadata, "NAT64 opened": nat64, "6to4 opened": sixtofour,
            "Teredo opened": teredo}


class Wall(unittest.TestCase):
    def setUp(self):
        with open(DOOR_WALL) as f:
            self.text = f.read()
        self.wc = load_check()

    def listing(self, text):
        """What nft list would print for this file, without loading it: the rules as written, nft's forms."""
        rules = re.findall(r"^\s+(meta skuid .*)$", text, re.M)
        out = ["table inet trigpoint_door_wall {", "chain out {",
               "type filter hook output priority filter; policy accept;"]
        for r in rules:
            r = r.replace('"agent"', "30034").replace('"trigpoint-egress"', "30035")
            r = r.replace("mark set 0x788", "mark set 0x00000788").replace("::ffff:0:0/96", "::ffff:0.0.0.0/96")
            r = r.replace("counter drop", "counter packets 0 bytes 0 drop")
            out.append(r)
        return "\n".join(out + ["}", "}"]) + "\n"

    def test_text(self):
        P = lambda t: self.wc.problem(t, "agent", 30034, "trigpoint-egress", 30035)
        self.assertIsNone(P(self.listing(self.text)))
        for name, t in variants(self.text).items():
            self.assertIsNotNone(P(self.listing(t)), name)

    @unittest.skipUnless(ROOT_NFT, "needs root, nft and unshare (a network namespace of its own)")
    def test_loaded_in_a_namespace(self):
        d = tempfile.mkdtemp(dir=os.environ.get("TMPDIR"))
        try:
            def run(text):
                p = os.path.join(d, "wall.nft")
                with open(p, "w") as f:
                    f.write(stand_ins(text))
                return subprocess.run(["unshare", "-n", "sh", "-c", 'nft -f "$1" && %s -I "$2" nobody daemon'
                                       % sys.executable, "sh", p, CHECK], capture_output=True, text=True, timeout=60)
            r = run(self.text)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("the wall is in place", r.stdout)
            for name, t in variants(self.text).items():
                r = run(t)
                self.assertNotEqual(r.returncode, 0, name)
        finally:
            shutil.rmtree(d, True)

    @unittest.skipUnless(ROOT_NFT, "needs root, nft and unshare")
    def test_broker_wall_loads(self):
        with open(BROKER_WALL) as f:
            t = f.read()
        self.assertIn('meta skuid "agent" ip daddr 127.0.0.1 tcp dport 788 meta mark set 0x788 accept', t)
        self.assertIn('meta skuid "trigpoint-egress" meta l4proto tcp accept', t)
        for u, s in (("agent", "nobody"), ("trigpoint-egress", "daemon"), ("trigpoint-tools-github", "bin"),
                     ("trigpoint-tools-slack", "sys"), ("trigpoint-tools", "games"), ("proxy", "man")):
            t = t.replace('"%s"' % u, '"%s"' % s)
        r = subprocess.run(["unshare", "-n", "nft", "-c", "-f", "-"], input=t, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


def load_broker_wall_module():
    spec = importlib.util.spec_from_file_location("broker_wall", os.path.join(TREE, "broker", "trigpoint_broker",
                                                                             "wall.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class BrokerEgressRows(unittest.TestCase):
    """Round 3 review, L3: the broker's trigpoint-wall-check egress requires the allowlist's rows, as agent-wall-check
    does for the door's wall: the shipped wall passes; a wall without the proxy's rows, with one missing or moved, with
    the loopback's answers not by connection state, or without the agent's marked row to 788, fails. As text always;
    as loaded by nft in a namespace of its own where it can run."""

    def setUp(self):
        with open(BROKER_WALL) as f:
            self.text = f.read()
        self.w = load_broker_wall_module()

    def listing(self, text):
        rules = re.findall(r"^\s+((?:meta skuid|oif|socket) .*)$", text[text.index("chain out {"):], re.M)
        out = ["table inet trigpoint {", "chain out {", "type filter hook output priority filter; policy accept;"]
        for r in rules:
            r = r.replace("counter drop", "counter packets 0 bytes 0 drop").replace("mark set 0x788", "mark set 0x00000788")
            r = r.replace("::ffff:0:0/96", "::ffff:0.0.0.0/96")
            r = re.sub(r'skuid "([^"]+)"', r"skuid \1", r)        # nft prints a user's name unquoted
            out.append(r)
        return "\n".join(out + ["}", "}"])

    def variants(self):
        t = self.text
        lines = t.splitlines(True)
        no_egress = "".join(ln for ln in lines if '"trigpoint-egress"' not in ln)
        one_gone = "".join(ln for ln in lines if not ('"trigpoint-egress"' in ln and "53" in ln))
        i = next(k for k, ln in enumerate(lines) if 'skuid "trigpoint-egress" meta l4proto tcp accept' in ln)
        moved = lines[:]
        moved[i], moved[i + 1] = moved[i + 1], moved[i]
        return {"no egress rows": no_egress, "one gone": one_gone, "moved": "".join(moved),
                "no reply rule": t.replace('    oif "lo" ct direction reply accept\n', ""),
                "no 788 row": "".join(ln for ln in lines if "dport 788" not in ln),
                "a range opened": t.replace("168.63.129.16, ", "", 1), "NAT64 opened": t.replace("64:ff9b::/96, ", "", 1),
                "6to4 opened": t.replace("2002::/16, ", "", 1), "Teredo opened": t.replace("2001::/23, ", "", 1),
                "2001::/23 narrowed": t.replace("2001::/23, ", "2001::/32, ", 1),
                "6to4 relay opened": t.replace("192.88.99.0/24, ", "", 1),
                "site-local opened": t.replace("fe80::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe80::/10, ff00::/8", 1),
                "3fff::/20 opened": t.replace("3fff::/20, ", "", 1),
                "SRv6 opened": t.replace("5f00::/16, ", "", 1),
                "the dummy prefix opened": t.replace("100::/63, ", "100::/64, ", 1)}

    def test_text(self):
        self.assertIsNone(self.w.egress_rows(self.listing(self.text)))
        for name, t in self.variants().items():
            self.assertIsNotNone(self.w.egress_rows(self.listing(t)), name)

    @unittest.skipUnless(ROOT_NFT, "needs root, nft and unshare (a network namespace of its own)")
    def test_loaded(self):
        def listed(t):
            for u, sub in (("agent", "nobody"), ("trigpoint-egress", "daemon"), ("trigpoint-tools-github", "bin"),
                           ("trigpoint-tools-slack", "sys"), ("trigpoint-tools", "games"), ("proxy", "man")):
                t = t.replace('"%s"' % u, '"%s"' % sub)
            r = subprocess.run(["unshare", "-n", "sh", "-c", "nft -f - && nft list chain inet trigpoint out"], input=t,
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            return r.stdout
        self.assertIsNone(self.w.egress_rows(listed(self.text), ("nobody", 65534), ("daemon", 1)))
        for name, t in self.variants().items():
            self.assertIsNotNone(self.w.egress_rows(listed(t), ("nobody", 65534), ("daemon", 1)), name)


def packets(text, ports, users):
    """The packet test's results for this wall, users swapped for stand-ins as given."""
    for u, sub in users:
        text = text.replace('"%s"' % u, '"%s"' % sub)
    d = tempfile.mkdtemp(dir=os.environ.get("TMPDIR"))
    try:
        p = os.path.join(d, "wall.nft")
        with open(p, "w") as f:
            f.write(text)
        r = subprocess.run(["unshare", "-n", sys.executable, "-I", PACKETS, p, ",".join(map(str, ports)), "nobody",
                            "daemon", "lp"], capture_output=True, text=True, timeout=600)
        if r.returncode:
            raise AssertionError(r.stderr[-2000:])
        return json.loads(r.stdout)
    finally:
        shutil.rmtree(d, True)


def want(ports, agent, egress, blocked):
    """The results a wall should give: agent and egress map a port (or outside, metadata) to a result; blocked is how
    a refused one shows (dropped or ECONNREFUSED); lp, a user the wall doesn't name, reaches everything."""
    w = {}
    for trick in ("plain", "sport788"):
        for dest in [str(p) for p in ports] + ["outside", "metadata"]:
            w["nobody %s %s" % (trick, dest)] = agent.get(dest, blocked)
            w["daemon %s %s" % (trick, dest)] = egress.get(dest, blocked)
            w["lp %s %s" % (trick, dest)] = "out" if dest in ("outside", "metadata") else "ok"
    return w


@unittest.skipUnless(ROOT_NFT and TUN_OK, "needs root, nft, unshare and /dev/net/tun (a network namespace of its own)")
class Packets(unittest.TestCase):
    def test_door_wall(self):
        with open(DOOR_WALL) as f:
            t = f.read()
        ports = (781, 782, 784, 788)
        users = (("agent", "nobody"), ("trigpoint-egress", "daemon"))
        got = packets(t, ports, users)
        w = want(ports, {"782": "ok", "784": "ok", "788": "ok"}, {"782": "ok", "outside": "out"}, "dropped")
        self.assertEqual(got, w)
        # the old row: the proxy's user, from source port 788, reached every port on the loopback (M2)
        old = packets(t.replace('oifname "lo" ct direction reply accept', 'oifname "lo" tcp sport 788 accept'),
                      ports, users)
        self.assertEqual(old["daemon sport788 781"], "ok")
        self.assertEqual(old["daemon plain 781"], "dropped")

    def test_broker_wall(self):
        with open(BROKER_WALL) as f:
            t = f.read()
        ports = (781, 782, 783, 784, 785, 786, 787, 788)
        users = (("agent", "nobody"), ("trigpoint-egress", "daemon"), ("trigpoint-tools-github", "bin"),
                 ("trigpoint-tools-slack", "sys"), ("trigpoint-tools", "games"), ("proxy", "man"))
        got = packets(t, ports, users)
        w = want(ports, {p: "ok" for p in ("782", "783", "784", "786", "787", "788")},
                 {"782": "ok", "outside": "out"}, "ECONNREFUSED")
        self.assertEqual(got, w)


if __name__ == "__main__":
    unittest.main()
