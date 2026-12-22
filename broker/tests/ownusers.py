# SPDX-License-Identifier: Apache-2.0
"""Test OS users for the tests that run servers as users of their own (joint review J5 item 4, J6 items 3, 7, 8, 9):
made as DEPLOY.md makes a server's user (a system user, no login shell, a group of its own, its home its own 0700
folder under the bench's scratch), and removed after, by name, with their home folders (each removed only if empty).
The bench runs as root."""
import os
import pwd
import shutil
import subprocess
import time

import bkit

HOMES = os.path.join(bkit.SCRATCH, "server-homes")


def home_of(user):
    return os.path.join(HOMES, user)


TOOLS = ("useradd", "userdel", "usermod", "groupdel", "setpriv")


def missing():
    """Why test users can't be made here (a reason to skip with), or None: checked before anything is run."""
    if os.geteuid() != 0:
        return "needs root to make test users (the bench runs as root)"
    gone = [x for x in TOOLS if not shutil.which(x)]
    return "needs %s to make test users: not found here" % ", ".join(gone) if gone else None


def available():
    return missing() is None


def make(servers, others=()):
    """Server users (each with its own 0700 home under HOMES) and other users (no home made). False if they can't be
    made."""
    if not available():
        return False
    os.makedirs(HOMES, exist_ok=True)
    os.chmod(HOMES, 0o755)
    for u in list(servers) + list(others):
        home = home_of(u) if u in servers else "/nonexistent"
        try:
            pw = pwd.getpwnam(u)
            if pw.pw_dir != home and subprocess.run(["usermod", "-d", home, u], capture_output=True).returncode:
                return False
        except KeyError:
            for n in range(5):                           # the user database's lock may be held a moment
                if subprocess.run(["useradd", "--system", "--no-create-home", "--home-dir", home, "--shell",
                                   "/usr/sbin/nologin", "--user-group", u], capture_output=True).returncode == 0:
                    break
                time.sleep(0.5)
            else:
                return False
        if u in servers:
            pw = pwd.getpwnam(u)
            os.makedirs(home, exist_ok=True)
            os.chown(home, pw.pw_uid, pw.pw_gid)
            os.chmod(home, 0o700)
    return True


OWN = "tpbj"                                            # every test user's name begins so
# each run's own users: two suites on one machine never share one (J25 generalist G-L3); still removed by exact name
RUN = "r%04x" % (os.getpid() & 0xffff)


def own(base):
    """This run's name for the test user base (tpbj5a -> tpbj5ar1a2b)."""
    return base + RUN


def remove(users, tries=10):
    """Each user, then each group of the same name (a group another test user had as its own is left by userdel),
    by name; then each home folder made for them, if empty. A user userdel won't remove while a process holds its uid
    (exit 8: a server still ending, or another process given the same uid) is removed with -f once the tries are
    spent: by its name, and only for the tests' own names (J19 generalist L3: tpbj* users were left behind)."""
    if not available():
        return                                           # nothing could have been made: nothing to remove
    for u in reversed(list(users)):
        for n in range(tries):                           # a process of its own may take a moment to end
            rc = subprocess.run(["userdel", u], capture_output=True).returncode
            if rc in (0, 6):                             # 6: no such user
                break
            time.sleep(0.5)
        else:
            if u.startswith(OWN):
                subprocess.run(["userdel", "-f", u], capture_output=True)
    for u in users:
        subprocess.run(["groupdel", u], capture_output=True)
        try:
            os.rmdir(home_of(u))
        except OSError:
            pass
    try:
        os.rmdir(HOMES)
    except OSError:
        pass
