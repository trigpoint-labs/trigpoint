#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Pin the door: write daemon/deploy/trigpoint-door.pin.json from this repository's door/ folder, or check it.

    python3 daemon/tools/repin_door.py [--check] [--repo DIR]

The door has no repository of its own: it is the release's door/ folder, pinned by its tree id (git rev-parse
HEAD:door). A tree id is the same in whichever commit holds that folder, so the release's own commit, made at
publication, doesn't change it. The box install (daemon/DEPLOY.md, "From the release") hashes /opt/trigpoint/door as
git would and stops unless it is the pin's tree.

The pin also names an archive of that tree and its sha256, as this git makes it. git archive of a tree (not a commit)
stamps each file with the clock's time unless --mtime is given, so the command fixes it (git 2.40 or later), and
git's own settings are left out (tar.umask set on the command line).

  (no flag)  writes the pin from HEAD:door. Commit door/ first: the pin is of the committed folder.
  --check    exits 1 when the pin's tree isn't HEAD:door, its archive command isn't the one for that tree, or (with
             the git the pin names) the archive's sha256 differs. CI runs it, so a change to door/ without a new
             pin fails the build.

Standard library and the git command only. Exit 0: the pin matches (or was written); 1: it doesn't; 2: could not run.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DAEMON = os.path.dirname(HERE)
PIN = os.path.join("daemon", "deploy", "trigpoint-door.pin.json")
MTIME = "1970-01-01T00:00:00Z"
ORDER = ("what", "pinned_by", "tree", "archive", "archive_sha256", "archive_git", "archive_note", "runs_with")


class CantRun(Exception):
    pass


def git(repo, *args, binary=False):
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", LC_ALL="C")
    env.pop("GIT_DIR", None)
    env.pop("GIT_WORK_TREE", None)
    try:
        r = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, env=env)
    except OSError as e:
        raise CantRun("can't run git: %s" % e)
    if r.returncode != 0:
        raise CantRun("git %s: %s" % (" ".join(args[:2]), r.stderr.decode(errors="replace").strip()[:300]))
    return r.stdout if binary else r.stdout.decode().strip()


def archive_args(tree):
    return ["-c", "tar.umask=0002", "archive", "--format=tar", "--mtime=" + MTIME, "--prefix=trigpoint-door/", tree]


def git_version(repo):
    m = re.search(r"(\d+)\.(\d+)", git(repo, "--version"))
    if not m:
        raise CantRun("can't read git's version")
    return "%s.%s" % m.groups()


def want(repo):
    """The pin as this repository's HEAD:door gives it."""
    tree = git(repo, "rev-parse", "HEAD:door")
    ver = git_version(repo)
    sha = hashlib.sha256(git(repo, *archive_args(tree), binary=True)).hexdigest()
    return {
        "what": "trigpoint-door (the agent's route to its model): this release's own door/ folder, pinned by its tree "
                "id (git rev-parse HEAD:door); the door has no repository of its own. daemon/tools/repin_door.py "
                "writes this file",
        "pinned_by": "the tree id, not a commit: it is the same in whichever commit holds door/, so the release's own "
                     "commit, made at publication, doesn't change it",
        "tree": tree,
        "archive": "git " + " ".join(archive_args(tree)),
        "archive_sha256": sha,
        "archive_git": ver,
        "archive_note": "the archive's sha256 as git %s makes it (--mtime needs git 2.40 or later: without it, git "
                        "archive of a tree stamps each file with the clock's time); with another git, check the "
                        "tree id instead" % ver,
        "runs_with": "python3 3.11 or later, standard library only: no pip, no venv, nothing fetched",
    }


def dump(pin):
    keys = [k for k in ORDER if k in pin] + sorted(k for k in pin if k not in ORDER)
    return "{" + ",\n ".join("%s: %s" % (json.dumps(k), json.dumps(pin[k])) for k in keys) + "}\n"


def check(repo, path):
    try:
        with open(path) as f:
            pin = json.load(f)
    except (OSError, ValueError) as e:
        raise CantRun("can't read the pin %s: %s" % (path, e))
    tree = git(repo, "rev-parse", "HEAD:door")
    bad = []
    if pin.get("tree") != tree:
        bad.append("the pin's tree is %s, door/ at HEAD is %s: run python3 daemon/tools/repin_door.py and commit the "
                   "pin" % (pin.get("tree"), tree))
    elif pin.get("archive") != "git " + " ".join(archive_args(tree)):
        bad.append("the pin's archive command isn't this tree's: %r" % pin.get("archive"))
    elif pin.get("archive_git") == git_version(repo):
        sha = hashlib.sha256(git(repo, *archive_args(tree), binary=True)).hexdigest()
        if pin.get("archive_sha256") != sha:
            bad.append("the archive's sha256 is %s here, the pin says %s" % (sha, pin.get("archive_sha256")))
    for k in ("commit",):
        if k in pin:
            bad.append("the pin names a %s: the door is pinned by its tree only" % k)
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="check the pin against HEAD:door; change nothing")
    ap.add_argument("--repo", default=os.path.dirname(DAEMON), help="the repository (default: this one)")
    a = ap.parse_args(argv)
    try:
        repo = git(a.repo, "rev-parse", "--show-toplevel")
        path = os.path.join(repo, PIN)
        if a.check:
            bad = check(repo, path)
            for b in bad:
                print("repin_door: " + b)
            if not bad:
                print("repin_door: the pin is door/ at HEAD (%s)" % git(repo, "rev-parse", "HEAD:door"))
            return 1 if bad else 0
        pin = want(repo)
        if git(repo, "status", "--porcelain", "--", "door"):
            print("repin_door: door/ has changes not committed; the pin is of door/ at HEAD", file=sys.stderr)
        tmp = path + ".new"
        with open(tmp, "w") as f:
            f.write(dump(pin))
        os.replace(tmp, path)
        print("repin_door: wrote %s: tree %s, archive sha256 %s (git %s)" % (
            PIN, pin["tree"], pin["archive_sha256"], pin["archive_git"]))
        return 0
    except CantRun as e:
        print("repin_door: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
