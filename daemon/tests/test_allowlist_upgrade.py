# SPDX-License-Identifier: Apache-2.0
"""AL29 (PREREG Amendment 1), outside review round 1, M3: a box installed before the allowlist, upgraded by the
docs' own blocks, keeps working.

As root, in a mount and network namespace of its own (never this machine's): a copy of /etc over /etc (so the users
made are made in the copy), scratch folders over /opt, /srv and /home, and a stand-in `systemctl` that, for each unit
it starts, runs the unit's own ExecStartPre lines, and for a oneshot (the wall) its ExecStart and ExecStartPost too; it
runs no server (the daemon's start stands in as writing its egress.token, as the daemon does when it starts).

The door-only box: the release candidate's (RC) users, wall and units, as its README installed them, all active. Then
the door README's upgrade block, verbatim but for its `git pull` (this checkout's files are copied in instead), and
step 4c: the wall, the daemon, the door and the egress proxy are active, and the wall check passes. The same block
without its `useradd` line leaves the wall down ("User does not exist"): the order matters.

The broker box: the RC's broker wall loads; the new one doesn't until the egress user exists; the upgrade block in
broker/DEPLOY.md makes the user before it installs and restarts the wall, then installs the proxy's unit, token and
egress.env. agent.service reads egress.env only if it is there."""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TREE = os.path.dirname(os.path.dirname(HERE))
RC = "9f0fca5"          # the release candidate without the allowlist (round 9 review: not 6f7545d)
TOOLS = os.getuid() == 0 and all(shutil.which(t) for t in ("nft", "unshare", "useradd", "git", "mount"))


def rc_there():
    if not TOOLS:
        return False
    r = subprocess.run(["git", "-C", TREE, "cat-file", "-e", RC + "^{commit}"], capture_output=True)
    return r.returncode == 0


FAKE_SYSTEMCTL = r'''#!/usr/bin/python3 -I
import os, re, subprocess, sys
ST = "/mnt/units"
os.makedirs(ST, exist_ok=True)


def unit(u):
    return u if "." in u else u + ".service"


def keys(text, key):
    text = re.sub(r"\\\n", " ", text)
    return [ln.split("=", 1)[1] for ln in text.splitlines() if ln.startswith(key + "=")]


def start(u):
    p = "/etc/systemd/system/" + unit(u)
    if not os.path.exists(p):
        print("Unit %s not found." % unit(u), file=sys.stderr)
        return False
    text = open(p).read()
    cmds = keys(text, "ExecStartPre")
    if (keys(text, "Type") or [""])[-1] == "oneshot":
        cmds += keys(text, "ExecStart") + keys(text, "ExecStartPost")
    for c in cmds:
        if subprocess.run(["/bin/sh", "-c", c.lstrip("+-@!:")]).returncode:
            print("Job for %s failed." % unit(u), file=sys.stderr)
            return False
    if unit(u) == "trigpoint-daemon.service" and os.path.exists("/opt/trigpoint-daemon/trigpoint_daemon/egress.py"):
        t = "/srv/trigpoint-daemon/state/egress.token"
        if not os.path.exists(t):
            with open(t, "w") as f:
                f.write("e" * 43)
    return True


a = sys.argv[1:]
if a[0] in ("restart", "start"):
    bad = 0
    for u in a[1:]:
        ok = start(u)
        open(os.path.join(ST, unit(u)), "w").write("active" if ok else "failed")
        bad += not ok
    sys.exit(1 if bad else 0)
if a[0] == "is-active":
    st = []
    for u in a[1:]:
        p = os.path.join(ST, unit(u))
        st.append(open(p).read() if os.path.exists(p) else "inactive")
    print("\n".join(st))
    sys.exit(0 if all(s == "active" for s in st) else 3)
sys.exit(0)      # daemon-reload, enable, stop
'''

# the RC's door README, step 1 (its users and the code's links) and step 3 and 4 (the wall, the daemon's and the
# door's units): its own lines, without apt, the clone (the RC's files are put in /opt/trigpoint), the place and keys
RC_DOOR = """set -e
useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin trigpoint
useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin door
useradd --create-home --shell /bin/bash agent
install -d -m 0755 /opt/trigpoint-door && ln -sfn /opt/trigpoint/door /opt/trigpoint-door/src
ln -sfn /opt/trigpoint/disc /opt/trigpoint-disc
ln -sfn /opt/trigpoint/daemon /opt/trigpoint-daemon
chown -R root:root /opt/trigpoint /opt/trigpoint-door; chmod -R go-w /opt/trigpoint /opt/trigpoint-door
install -d -m 0755 -o root -g root /srv/trigpoint-daemon
install -d -m 0700 -o trigpoint -g trigpoint /srv/trigpoint-daemon/state
install -d -m 0755 /etc/trigpoint-door
install -m 0644 /opt/trigpoint-door/src/deploy/agent-wall.nft /etc/trigpoint-door/agent-wall.nft
install -m 0644 /opt/trigpoint-door/src/deploy/trigpoint-door-wall.service /etc/systemd/system/
install -m 0644 /opt/trigpoint-door/src/deploy/trigpoint-daemon.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable trigpoint-door-wall trigpoint-daemon
systemctl restart trigpoint-door-wall trigpoint-daemon
install -d -m 0750 -o root -g agent /etc/trigpoint/agent
install -m 0644 /opt/trigpoint-door/src/deploy/trigpoint-door.service /etc/systemd/system/
systemctl restart trigpoint-door
systemctl is-active trigpoint-door-wall trigpoint-daemon trigpoint-door
"""


def doc_block(path, after):
    """The first ```sh block after the line starting with `after`."""
    with open(path) as f:
        text = f.read()
    i = text.index(after)
    m = re.search(r"```sh\n(.*?)```", text[i:], re.S)
    return m.group(1)


def indented_block(path, after):
    """The first block indented four spaces after the paragraph starting with `after`."""
    with open(path) as f:
        lines = f.read()[0:].splitlines()
    i = next(k for k, ln in enumerate(lines) if ln.startswith(after))
    while not lines[i].startswith("    "):
        i += 1
    out = []
    while i < len(lines) and (lines[i].startswith("    ") or not lines[i].strip()):
        out.append(lines[i][4:])
        i += 1
    return "\n".join(out).strip() + "\n"


class Root:
    """A scratch root: a copy of /etc, empty /opt, /srv and /home, the RC's tree, this checkout's tree."""

    def __init__(self):
        self.d = tempfile.mkdtemp(dir=os.environ.get("TMPDIR"))
        for n in ("opt/trigpoint", "srv", "home", "bin", "new"):
            os.makedirs(os.path.join(self.d, n))
        subprocess.run(["cp", "-a", "/etc", os.path.join(self.d, "etc")], check=True)
        subprocess.run("git -C %s archive %s | tar -x -C %s" % (TREE, RC, os.path.join(self.d, "opt", "trigpoint")),
                       shell=True, check=True)
        files = subprocess.run(["git", "-C", TREE, "ls-files", "-co", "--exclude-standard", "-z"],
                               capture_output=True, check=True).stdout
        subprocess.run(["tar", "-C", TREE, "--null", "-T", "-", "-cf", "-"], input=files, check=True,
                       stdout=open(os.path.join(self.d, "new.tar"), "wb"))
        subprocess.run(["tar", "-xf", os.path.join(self.d, "new.tar"), "-C", os.path.join(self.d, "new")],
                       check=True)
        p = os.path.join(self.d, "bin", "systemctl")
        with open(p, "w") as f:
            f.write(FAKE_SYSTEMCTL)
        os.chmod(p, 0o755)

    def run(self, script):
        """script, as root in the namespace, with the scratch root at /mnt and over /etc, /opt, /srv and /home."""
        with open(os.path.join(self.d, "run.sh"), "w") as f:
            f.write(script)
        inner = ("mount --bind {d} /mnt && mount --bind {d}/etc /etc && mount --bind {d}/opt /opt && "
                 "mount --bind {d}/srv /srv && mount --bind {d}/home /home && "
                 "PATH=/mnt/bin:/usr/sbin:/usr/bin:/sbin:/bin exec /bin/sh /mnt/run.sh").format(d=self.d)
        return subprocess.run(["unshare", "-m", "-n", "/bin/sh", "-c", inner], capture_output=True, text=True,
                              timeout=600)

    def close(self):
        shutil.rmtree(self.d, True)


@unittest.skipUnless(rc_there(), "needs root, nft, unshare, useradd, mount and the release candidate's commit")
class Upgrade(unittest.TestCase):
    def door_upgrade(self):
        b = doc_block(os.path.join(TREE, "door", "README.md"), "## Upgrading a box installed before the allowlist")
        pull = "git -C /opt/trigpoint pull --ff-only\n"
        self.assertIn(pull, b)
        return b.replace(pull, "cp -aT /mnt/new /opt/trigpoint\n")

    def test_door_box(self):
        up = self.door_upgrade()
        # the proxy stops first, while the daemon still runs to hear what its connections moved
        self.assertLess(up.index("systemctl stop trigpoint-egress"),
                        up.index("systemctl stop trigpoint-door trigpoint-daemon"))
        step4c = doc_block(os.path.join(TREE, "door", "README.md"), "**4c.")
        r = Root()
        try:
            out = r.run(RC_DOOR + "echo '== upgrade'\n" + "set -e\n" + up + "echo '== 4c'\n" +
                        step4c + "systemctl is-active trigpoint-egress\n"
                        "/usr/bin/python3 -I /opt/trigpoint-door/src/deploy/agent-wall-check\n"
                        "nft list table inet trigpoint_door_wall | grep -c 'ct direction reply accept'\n"
                        "stat -c '%U:%G %a' /etc/trigpoint-egress/daemon.token /etc/trigpoint/agent/egress.env\n")
            self.assertEqual(out.returncode, 0, out.stdout[-3000:] + out.stderr[-3000:])
            rc, rest = out.stdout.split("== upgrade\n")
            states = lambda t: [ln for ln in t.splitlines() if ln in ("active", "failed", "inactive")]
            self.assertEqual(states(rc), ["active"] * 3)                   # the RC box, working
            upgraded, after = rest.split("== 4c\n")
            self.assertEqual(states(upgraded), ["active"] * 3)             # the upgrade block's own last line
            self.assertEqual(states(after), ["active"])                    # the proxy's unit
            self.assertIn("the wall is in place", after)
            self.assertIn("trigpoint-egress:trigpoint-egress 400", after)
            self.assertIn("root:agent 644", after)
        finally:
            r.close()

    def test_door_box_without_the_user_first(self):
        up = self.door_upgrade()
        line = [ln for ln in up.splitlines() if "useradd" in ln]
        self.assertEqual(len(line), 1)
        self.assertLess(up.index(line[0]), up.index("agent-wall.nft"))
        r = Root()
        try:
            out = r.run(RC_DOOR + "echo '== upgrade'\n" + up.replace(line[0] + "\n", ""))
            rest = out.stdout.split("== upgrade\n")[1]
            self.assertNotIn("active\nactive\nactive", rest)
            self.assertIn("Job for trigpoint-door-wall.service failed", out.stderr)
            self.assertIn("User does not exist", out.stderr)
        finally:
            r.close()

    def test_broker_box(self):
        block = indented_block(os.path.join(TREE, "broker", "DEPLOY.md"), "An upgrade, as root:")
        user = next(ln for ln in block.splitlines() if "useradd" in ln and "trigpoint-egress" in ln)
        self.assertLess(block.index("systemctl stop trigpoint-egress"),
                        block.index("systemctl stop agent trigpoint-broker trigpoint-daemon"))
        wall = block.index("/opt/trigpoint-broker/deploy/wall.nft /etc/trigpoint/wall.nft")
        self.assertLess(block.index(user), wall)
        self.assertLess(wall, block.index("systemctl restart trigpoint-wall"))
        for want in ("trigpoint-egress.service", "/etc/trigpoint-egress/daemon.token", "egress.environment",
                     "systemctl enable trigpoint-egress; systemctl restart trigpoint-egress"):
            self.assertIn(want, block)
        self.assertLess(block.index("systemctl restart trigpoint-daemon"), block.index("egress.token"))
        with open(os.path.join(TREE, "daemon", "deploy", "agent.service")) as f:
            self.assertIn("\nEnvironmentFile=-/etc/trigpoint/agent/egress.env\n", f.read())
        r = Root()
        try:
            users = "".join("useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin %s\n" % u for u in
                            ("trigpoint", "door", "trigpoint-tools", "trigpoint-tools-github",
                             "trigpoint-tools-slack"))
            out = r.run("set -e\n" + users + "useradd --create-home --shell /bin/bash agent\n"
                        "nft -f /opt/trigpoint/broker/deploy/wall.nft && echo 'rc wall loaded'\n"
                        "nft -f /mnt/new/broker/deploy/wall.nft 2>&1 | grep -c 'User does not exist' || true\n"
                        + user + "\n"
                        "nft -f /mnt/new/broker/deploy/wall.nft && echo 'new wall loaded'\n")
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            lines = out.stdout.split("\n")
            self.assertEqual(lines[0], "rc wall loaded")
            self.assertNotEqual(lines[1], "0")                  # refused: the user isn't there yet
            self.assertEqual(lines[2], "new wall loaded")
        finally:
            r.close()


if __name__ == "__main__":
    unittest.main()
