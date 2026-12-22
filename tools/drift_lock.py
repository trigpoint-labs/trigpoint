#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The drift lock: the checker's code may not change without the spec changing with it.

    python3 tools/drift_lock.py --base REV [--head REV]     the files changed between two commits (git diff)
    python3 tools/drift_lock.py --files FILE                 the changed paths, one a line ("-" for stdin)
    python3 tools/drift_lock.py --check-list                 CHECKER is the checker's whole import closure

--repo PATH and --prefix P read another repository's history (the disc's own, with --prefix disc/), read only.

It fails (exit 1) when any file of the checker's code changed and no spec file did. The checker's code is
`disc/bin/trigpoint-verify` and every module of `trigpoint_disc` it imports, directly or not (CHECKER below: the
check rules in check.py and the modules they use). The spec is `disc/SPEC.md`; a line added to SPEC.md's change log,
the `disc/SPEC_CHANGES_*.md` files, counts too (a change that leaves the format as it is says so there).

`--check-list` reads the imports of disc/trigpoint_disc/verify.py and of every module they reach, and fails if
CHECKER leaves one out or names a file that is not there, so the list cannot go stale unseen.

Exit 0: no drift; 1: drift (or a stale list); 2: could not run.
"""
import argparse
import ast
import fnmatch
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CHECKER = (
    "disc/bin/trigpoint-verify",
    "disc/trigpoint_disc/__init__.py",
    "disc/trigpoint_disc/verify.py",
    "disc/trigpoint_disc/check.py",
    "disc/trigpoint_disc/approval.py",
    "disc/trigpoint_disc/container.py",
    "disc/trigpoint_disc/ed25519.py",
    "disc/trigpoint_disc/fmt.py",
    "disc/trigpoint_disc/hss.py",
    "disc/trigpoint_disc/jcs.py",
    "disc/trigpoint_disc/merkle.py",
    "disc/trigpoint_disc/note.py",
    "disc/trigpoint_disc/p256.py",
    "disc/trigpoint_disc/p256_sign.py",
    "disc/trigpoint_disc/roles.py",
    "disc/trigpoint_disc/safeio.py",
    "disc/trigpoint_disc/profiles/__init__.py",
    "disc/trigpoint_disc/profiles/sealed_run.py",
)
SPEC = ("disc/SPEC.md", "disc/SPEC_CHANGES_*.md")


def judge(changed):
    """(ok, checker files changed, spec files changed)."""
    changed = [c.strip() for c in changed if c.strip()]
    code = sorted(c for c in changed if c in CHECKER)
    spec = sorted(c for c in changed if any(fnmatch.fnmatchcase(c, p) for p in SPEC))
    return (not code or bool(spec)), code, spec


def git_changed(base, head, root=ROOT, prefix=""):
    out = subprocess.run(["git", "-C", root, "diff", "--name-only", "--no-renames", "%s..%s" % (base, head)],
                         capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip() or "git diff failed")
    return [prefix + p for p in out.stdout.splitlines()]


def closure(root=ROOT):
    """Every file the checker loads: bin/trigpoint-verify, verify.py and the trigpoint_disc modules they reach."""
    pkg = os.path.join(root, "disc", "trigpoint_disc")
    seen, todo = set(), ["trigpoint_disc.verify", "trigpoint_disc"]
    while todo:
        mod = todo.pop()
        if mod in seen:
            continue
        seen.add(mod)
        rel = mod.split(".")[1:]
        path = os.path.join(pkg, *rel) + ".py"
        if not os.path.isfile(path):
            path = os.path.join(pkg, *rel, "__init__.py")
        if not os.path.isfile(path):
            continue
        if rel:                                          # a package's modules load its __init__ first
            todo.append(".".join(mod.split(".")[:-1]))
        tree = ast.parse(open(path, encoding="utf-8").read(), path)
        here = mod if path.endswith("__init__.py") else ".".join(mod.split(".")[:-1])
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if node.level:
                    base = here.split(".")[:len(here.split(".")) - (node.level - 1)]
                    target = ".".join(base + ([node.module] if node.module else []))
                else:
                    target = node.module or ""
                if not target.startswith("trigpoint_disc"):
                    continue
                todo.append(target)
                for a in node.names:                     # from . import check: check is a module
                    todo.append(target + "." + a.name)
            elif isinstance(node, ast.Import):
                todo += [a.name for a in node.names if a.name.startswith("trigpoint_disc")]
    files = {"disc/bin/trigpoint-verify"}
    for mod in seen:
        rel = mod.split(".")[1:]
        for path in (os.path.join(pkg, *rel) + ".py", os.path.join(pkg, *rel, "__init__.py")):
            if os.path.isfile(path):
                files.add(os.path.relpath(path, root).replace(os.sep, "/"))
                break
    return files


def check_list(root=ROOT):
    want = closure(root)
    missing = sorted(want - set(CHECKER))
    extra = sorted(c for c in CHECKER if not os.path.isfile(os.path.join(root, c)))
    return missing, extra


def main(argv=None):
    ap = argparse.ArgumentParser(description="Fail when the checker's code changes without disc/SPEC.md.")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--base", help="the commit to compare with (a pull request's base, or the push's before)")
    g.add_argument("--files", help="a file of changed paths, one a line, or - for stdin")
    g.add_argument("--check-list", action="store_true", help="check CHECKER against the checker's imports")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--repo", default=ROOT, help="the repository whose history --base reads (default: this one)")
    ap.add_argument("--prefix", default="", help="put before each changed path (disc/ for the disc's own repo)")
    a = ap.parse_args(argv)
    if a.check_list:
        missing, extra = check_list()
        for m in missing:
            print("drift_lock: CHECKER leaves out %s, which the checker imports" % m)
        for e in extra:
            print("drift_lock: CHECKER names %s, which is not there" % e)
        if missing or extra:
            return 1
        print("drift_lock: CHECKER is the checker's whole import closure (%d files)" % len(CHECKER))
        return 0
    try:
        if a.files:
            changed = (sys.stdin if a.files == "-" else open(a.files, encoding="utf-8")).read().splitlines()
        else:
            changed = git_changed(a.base, a.head, a.repo, a.prefix)
    except (OSError, RuntimeError) as e:
        print("drift_lock: could not read the changed files: %s" % e, file=sys.stderr)
        return 2
    ok, code, spec = judge(changed)
    if ok:
        if code:
            print("drift_lock: the checker's code changed (%s), and so did the spec (%s)" % (", ".join(code),
                                                                                             ", ".join(spec)))
        else:
            print("drift_lock: the checker's code did not change")
        return 0
    print("drift_lock: the checker's code changed and disc/SPEC.md did not:")
    for c in code:
        print("  %s" % c)
    print("Change disc/SPEC.md in the same push or pull request, or add a line to its change log "
          "(disc/SPEC_CHANGES_*.md) saying why the format is unchanged.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
