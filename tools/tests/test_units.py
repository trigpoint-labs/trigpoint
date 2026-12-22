# SPDX-License-Identifier: Apache-2.0
"""The systemd units the box install ships: every line systemd reads is one it can parse. SocketBindAllow= and
SocketBindDeny= take one rule a line (systemd 255 ignores a line with several, and a SocketBindDeny=any left with no
allow would keep the service from binding at all where systemd is built +BPF_FRAMEWORK); and, where systemd-analyze
is installed, `systemd-analyze verify` of each unit, beside the units it names, prints nothing but what this machine
lacks (the programs a box installs), and exits 0 when it prints nothing."""
import glob
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# each set is checked together: the box with the broker (the daemon's units beside the broker's wall), and the door's
SETS = [("daemon/deploy", "broker/deploy"), ("door/deploy",)]
# what this machine lacks, never the unit's fault: the programs the install puts under /opt, each by its exact path
# (the only lines let through: a path mistyped in a unit is still printed, and fails)
PROGRAMS = ("/opt/trigpoint-door/bin/trigpoint-door",        # daemon/deploy: the launcher daemon/DEPLOY.md installs
            "/opt/trigpoint-door/src/bin/trigpoint-door")    # door/deploy: the door's checkout, door/README step 1
ENVIRONMENT = re.compile(r"^[\w@.-]+: Command (%s) is not executable: No such file or directory$"
                         % "|".join(re.escape(p) for p in PROGRAMS))


def units(dirs):
    out = []
    for d in dirs:
        d = os.path.join(ROOT, d)
        out += sorted(glob.glob(os.path.join(d, "*.service")) + glob.glob(os.path.join(d, "*.timer")))
    return out


def verify(files):
    """{unit: (exit status, [lines it printed but the environment's])} for each unit, checked beside the others."""
    out = {}
    with tempfile.TemporaryDirectory() as t:
        for u in files:
            shutil.copy(u, t)
        for u in files:
            r = subprocess.run(["systemd-analyze", "verify", os.path.join(t, os.path.basename(u))],
                               capture_output=True, text=True, timeout=60)
            lines = [l for l in (r.stdout + r.stderr).splitlines() if l.strip()]
            out[u] = (r.returncode, [l for l in lines if not ENVIRONMENT.match(l)], len(lines))
    return out


@unittest.skipUnless(units(sum(SETS, ())), "no units here")
class Units(unittest.TestCase):
    def test_one_rule_a_socket_bind_line(self):
        seen = 0
        for u in units(sum(SETS, ())):
            with open(u, encoding="utf-8") as f:
                text = f.read()
            for n, line in enumerate(text.splitlines(), 1):
                m = re.match(r"^\s*(SocketBindAllow|SocketBindDeny)\s*=(.*)$", line)
                if m:
                    seen += 1
                    self.assertEqual(len(m.group(2).split()), 1, "%s:%d: one rule a line: %s" % (u, n, line))
        self.assertGreater(seen, 0)

    @unittest.skipUnless(shutil.which("systemd-analyze"), "no systemd-analyze here")
    def test_systemd_reads_every_line(self):
        bad = []
        for dirs in SETS:
            for u, (rc, lines, printed) in verify(units(dirs)).items():
                name = os.path.relpath(u, ROOT)
                bad += ["%s: %s" % (name, l) for l in lines]
                if rc != 0 and not (printed and not lines):
                    bad.append("%s: systemd-analyze verify exited %d" % (name, rc))
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
