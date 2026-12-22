# SPDX-License-Identifier: Apache-2.0
"""Test kit: a disc made as an owner would make it, a software passkey, and the disc's own tools."""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
# the disc's library: TRIGPOINT_DISC, or the release's own disc/ beside daemon/
DISC = os.environ.setdefault("TRIGPOINT_DISC", os.path.join(os.path.dirname(ROOT), "disc"))
DISC = os.path.abspath(DISC)
os.environ["TRIGPOINT_DISC"] = DISC
# the door's source, for the tests that run the door with the daemon: TPD_DOOR_SRC, or the older TRIGPOINT_DOOR, or
# the release's own door/ beside daemon/. A test that needs it and can't find it skips.
DOOR_SRC = os.path.abspath(os.environ.get("TPD_DOOR_SRC") or os.environ.get("TRIGPOINT_DOOR")
                           or os.path.join(os.path.dirname(ROOT), "door"))
sys.path.insert(0, ROOT)
sys.path.insert(0, DISC)

import trigpoint_daemon  # noqa: E402,F401
from trigpoint_daemon import tpcrypto as C  # noqa: E402
from trigpoint_disc import fmt, note, place  # noqa: E402
from trigpoint_disc import roles as R  # noqa: E402

# moves every fixed port the tests use: they take PORT_BASE + 7 to PORT_BASE + 104 (with the default, 7787 to 7884)
PORT_BASE = int(os.environ.get("TPD_TEST_PORT_BASE", "7780"))


def port(n):
    """A test's fixed port, moved by TPD_TEST_PORT_BASE on a shared machine."""
    return PORT_BASE + (n - 7780)


def free_port():
    """A port among the tests' own (port(7820) to port(7859), moved by TPD_TEST_PORT_BASE) that nothing holds now,
    never one the system picks: a test's server on port 0 lands anywhere on a shared machine."""
    import socket
    for _ in range(40):
        n = _next_free[0]
        _next_free[0] = 7820 + (n - 7820 + 1) % 40      # the next one round: two asked in a row are two ports
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", port(n)))
            return port(n)
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free test port")


_next_free = [7820]


ORIGIN = "http://localhost:%d" % port(7799)
RP = "localhost"
NAME = "test-agent"
CAPS = {"day_cents": 500, "month_cents": 10000, "reply_tokens": 32000, "day_calls": 1000, "jobs": {}}
REFLECTION = {"trigger": {"rows": 2000, "runs": 20, "notable": 5}, "min_gap_s": 3600, "max_gap_s": 604800,
              "budget": {"usd_cents": 50}, "lands_in": "growth"}


def tool(name, *args):
    p = subprocess.run([sys.executable, os.path.join(DISC, "bin", name)] + [str(a) for a in args],
                       capture_output=True)
    return p.returncode, p.stdout.decode(), p.stderr.decode()


def soft(op, store, origin=ORIGIN, rp=RP, **kw):
    out = subprocess.check_output(["node", os.path.join(HERE, "softauth.js"),
                                   json.dumps(dict(op=op, store=store, rpId=rp, origin=origin, **kw))])
    return json.loads(out)


def passkey(store, origin=ORIGIN, rp=RP):
    """A new software passkey; returns the disc Key a roles statement registers for it."""
    ch = C.b64u(os.urandom(32))
    c = soft("create", store, origin=origin, rp=rp, challenge=ch)
    cred = C.webauthn_register(c["attestationObject"], c["clientDataJSON"], C.unb64u(ch), origin, rp)
    return R.Key("webauthn-es256", C.unb64u(cred["pub"]), credential_id=C.unb64u(cred["id"]), rp_id=rp,
                 origin=origin)


class Rig:
    """A disc in a temp folder: owner key and log key from keygen, the owner's own machine's files apart from the
    daemon's, a Mac passkey registered as an approver at init, and the agent's first proposal."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="tpd-")
        self.keys = os.path.join(self.dir, "owner-machine")
        rc, out, err = tool("trigpoint-disc", "keygen", self.keys, "--disc", NAME)
        assert rc == 0, err
        self.owner_key = os.path.join(self.keys, "owner.key")
        self.log_key = os.path.join(self.keys, "log.key")
        self.mac = os.path.join(self.dir, "mac-passkey.json")
        self.mac_key = passkey(self.mac)
        with open(self.log_key) as f:
            seed = note.Signer.from_skey(f.read().strip()).seed
        self.place = os.path.join(self.dir, "place")
        place.Place.create(self.place, NAME, R.LocalKey.from_file(self.owner_key), seed,
                           {"MAP.md": b"# Map\n\nWhere the agent goes.\n"}, CAPS, REFLECTION,
                           {"name": "harness", "sha256": fmt.digest(b"h")},
                           {"name": "brain", "sha256": fmt.digest(b"b")}, fmt.now(), approvers=[self.mac_key])
        self.seed = seed

    def propose(self, pid, text, target="paper:MAP.md"):
        P = place.Place(self.place)
        P.propose(pid, text, target, fmt.now())
        P.checkpoint(self.seed)
        P.sign(self.seed)

    def assert_on(self, h, store=None, origin=ORIGIN, rp=RP):
        """A passkey assertion over H (hex), as the browser returns it."""
        return soft("get", store or self.mac, origin=origin, rp=rp, challenge=C.b64u(bytes.fromhex(h)))
