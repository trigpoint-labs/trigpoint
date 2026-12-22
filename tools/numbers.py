#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Every public number of a release tree, read off the tree itself, as one plain list.

    python3 tools/numbers.py [TREE] [--no-tests]

Nothing in it is typed by hand: test counts come from test discovery, versions from each part's own files, commit ids
from SOURCES.txt, file counts from the tree (git ls-files in a git checkout), and every figure the root README.md and
KNOWN_LIMITS.md state is listed with the file and line it was read from. On release day, the site and the README are
checked line by line against this list, made from the tagged build.

Test discovery imports each part's test modules in a child process (no test runs, and no bytecode is written): the
disc's unittest suite, the daemon's and the broker's (with the disc and the daemon beside them), the golden and the
tools tests, and the door's test scripts, which are scripts rather than unittest cases and are counted as files.
--no-tests leaves discovery out.

Exit 0 when the list was printed, 2 when TREE is not a release tree (no SOURCES.txt).
"""
import argparse
import os
import re
import subprocess
import sys

HARNESSES = ("Hermes", "Claude Code", "OpenClaw", "LangGraph", "the OpenAI Agents SDK", "OpenAI Agents SDK", "Strands")
DOCS = ("README.md", "KNOWN_LIMITS.md")
# a figure: money, a number with a unit, "N of M", or a bare number; section and rule references are passed over
FIGURE = re.compile(r"US\$\d+(?:[.,]\d+)*|(?<![\w.$/#-])\d+(?:[.,]\d+)*(?:\s?(?:MB|GB|MiB|KB|ms|s|%|minutes|"
                    r"seconds|hours|days|tokens|connections))?(?:\s+of\s+(?:its\s+)?\d[\d,]*)?(?![\w%-])")
NOT_A_FIGURE = re.compile(r"\b(section|sections|step|steps|SPEC\.md|D|MEM-|VER-|APR-|WTN-|LOCK-|BL|J|item|Amendment|"
                          r"rule|Python|Ubuntu|v|rc|line|lines|ROLE-|SIG-)\s?-?$", re.I)

COUNT = r"""
import os, sys, unittest
top, start = sys.argv[1], sys.argv[2]
sys.path.insert(0, top)
try:
    suite = unittest.defaultTestLoader.discover(start, pattern="test_*.py", top_level_dir=top)
except Exception as e:
    print("error %s" % type(e).__name__); sys.exit(0)
def walk(s):
    for t in s:
        if isinstance(t, unittest.TestSuite):
            yield from walk(t)
        else:
            yield t
tests = list(walk(suite))
failed = [t for t in tests if type(t).__name__ == "_FailedTest"]
print("%d %d" % (len(tests) - len(failed), len(failed)))
"""


def count_tests(root, top, start, env_extra):
    if not os.path.isdir(os.path.join(top, start)):
        return "no tests here"
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", **env_extra)
    r = subprocess.run([sys.executable, "-B", "-c", COUNT, top, start], cwd=top, env=env, capture_output=True,
                       text=True, timeout=600)
    out = (r.stdout.strip().splitlines() or ["error no output"])[-1]
    if out.startswith("error"):
        return out
    n, bad = out.split()
    return "%s tests%s" % (n, (", %s modules that did not import" % bad) if bad != "0" else "")


def git_root(path):
    """The tree's own git checkout, or None: then files are counted on disk."""
    r = subprocess.run(["git", "-C", path, "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    if r.returncode == 0 and os.path.realpath(r.stdout.strip()) == os.path.realpath(path):
        return path
    return None


def files_under(path, git=None):
    """The files git tracks under path (git ls-files) in a git checkout, so that ignored and untracked files (a .venv,
    __pycache__, test results) are not counted; else every file on disk but .git and __pycache__."""
    if git:
        r = subprocess.run(["git", "-C", path, "ls-files", "-z"], capture_output=True)
        if r.returncode == 0:
            return len([f for f in r.stdout.split(b"\0") if f])
    n = 0
    for dp, dn, fn in os.walk(path):
        dn[:] = [d for d in dn if d not in (".git", "__pycache__")]
        n += len(fn)
    return n


def version_of(part_dir):
    for rel in ("pyproject.toml",):
        p = os.path.join(part_dir, rel)
        if os.path.isfile(p):
            m = re.search(r'^version\s*=\s*"([^"]+)"', open(p, encoding="utf-8").read(), re.M)
            if m:
                return m.group(1), rel
    for dp, dn, fn in os.walk(part_dir):
        dn[:] = [d for d in dn if d not in ("tests", ".git", "__pycache__", "node_modules")]
        if "__init__.py" in fn and dp != part_dir and os.path.dirname(dp) == part_dir:
            m = re.search(r'^__version__\s*=\s*"([^"]+)"', open(os.path.join(dp, "__init__.py"), encoding="utf-8").read(),
                          re.M)
            if m:
                return m.group(1), os.path.relpath(os.path.join(dp, "__init__.py"), part_dir)
    return None, None


def prose_paragraphs(path):
    """(first line number, [(line number, text)]) for each prose paragraph."""
    para = []
    for n, line in prose_lines(path):
        if line.strip():
            para.append((n, line.strip()))
        elif para:
            yield para
            para = []
    if para:
        yield para


def prose_lines(path):
    """(line number, line) for the prose of a Markdown file: code blocks and HTML comments left out."""
    code = False
    for n, line in enumerate(open(path, encoding="utf-8").read().split("\n"), 1):
        if line.startswith("```"):
            code = not code
            continue
        if code or line.strip().startswith("<!--"):
            continue
        yield n, line


def figures(line, with_pos=False):
    """The figures a stretch of prose states, in order: section, rule and version numbers left out."""
    # link targets and code spans aren't figures: blanked to the same length, so positions still match the line
    clean = re.sub(r"\]\([^)]*\)", lambda m: "]" + " " * (len(m.group(0)) - 1), line)
    clean = re.sub(r"`[^`]*`", lambda m: m.group(0) if re.search(r"US\$|\d+ ?MB", m.group(0))
                   else "`" + " " * (len(m.group(0)) - 2) + "`", clean)
    out = []
    for m in FIGURE.finditer(clean):
        before = clean[:m.start()]
        if NOT_A_FIGURE.search(before[-12:]) or re.match(r"[\w-]|\.\w", clean[m.end():m.end() + 2] or " "):
            continue
        out.append((m.group(0).strip().rstrip(".,"), m.start()))
    return out if with_pos else [f for f, _ in out]


def main(argv=None):
    ap = argparse.ArgumentParser(description="Every public number of a release tree, read off the tree.")
    ap.add_argument("tree", nargs="?", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--no-tests", action="store_true", help="leave test discovery out")
    a = ap.parse_args(argv)
    root = os.path.abspath(a.tree)
    src = os.path.join(root, "SOURCES.txt")
    if not os.path.isfile(src):
        print("numbers: %s is not a release tree (no SOURCES.txt)" % root, file=sys.stderr)
        return 2
    parts = [p for p in ("disc", "daemon", "door", "broker") if os.path.isdir(os.path.join(root, p))]
    print("# Numbers of the release tree at %s" % root)
    print()
    print("## Commits (SOURCES.txt)")
    for line in open(src, encoding="utf-8").read().split("\n"):
        if line.strip():
            print("- %s" % line.strip())
    print()
    print("## Versions and tag")
    versions = {}
    for p in parts:
        v, where = version_of(os.path.join(root, p))
        versions[p] = v
        print("- %s: %s (%s)" % (p, v or "none found", "%s/%s" % (p, where) if where else "-"))
    if len(set(versions.values())) == 1:
        print("- the parts agree: %s" % next(iter(versions.values())))
    else:
        # the disc's version is the release's (its commands print it); every part should say the same
        ref = versions.get("disc") or next(v for v in versions.values() if v)
        for p, v in versions.items():
            if v != ref:
                print("- FLAG: %s is %s, where the disc is %s" % (p, v or "unversioned", ref))
    tag = subprocess.run(["git", "-C", root, "describe", "--tags", "--exact-match"], capture_output=True, text=True)
    print("- tag: %s" % (tag.stdout.strip() if tag.returncode == 0 else "none (not a tagged git checkout)"))
    print()
    git = git_root(root)
    print("## Files (%s)" % ("tracked by git" if git else "on disk"))
    print("- whole tree: %d" % files_under(root, git))
    for p in parts + ["golden", "tools"]:
        if os.path.isdir(os.path.join(root, p)):
            print("- %s/: %d" % (p, files_under(os.path.join(root, p), git)))
    print()
    if not a.no_tests:
        print("## Tests, by discovery (counted, not run)")
        disc, daemon = os.path.join(root, "disc"), os.path.join(root, "daemon")
        env = {"TRIGPOINT_DISC": disc, "TRIGPOINT_DAEMON": daemon}
        if "door" in parts:
            env["TPD_DOOR_SRC"] = os.path.join(root, "door")
        print("- disc: %s" % count_tests(root, disc, "tests", env))
        if "daemon" in parts:
            print("- daemon: %s" % count_tests(root, os.path.join(daemon, "tests"), ".", env))
        if "broker" in parts:
            print("- broker: %s" % count_tests(root, os.path.join(root, "broker", "tests"), ".", env))
        if "door" in parts:
            d = os.path.join(root, "door", "tests")
            scripts = sorted(f for f in os.listdir(d) if re.match(r"(test_.*|fuzz|p10)\.py$", f))
            print("- door: %d test scripts (scripts, not unittest cases)" % len(scripts))
        print("- golden: %s" % count_tests(root, os.path.join(root, "golden"), ".", env))
        print("- tools: %s" % count_tests(root, os.path.join(root, "tools", "tests"), ".", env))
        print()
    print("## Harnesses, as the docs name them")
    names = [os.path.join(root, d) for d in DOCS] + [os.path.join(root, p, "README.md") for p in parts]
    for path in names:
        if not os.path.isfile(path):
            continue
        for para in prose_paragraphs(path):
            # read whole, so a list wrapped over two lines is one list; given in the order the text names them
            text = " ".join(line for _, line in para)
            for sentence in re.split(r"(?<=[.;:])\s", text):
                found = sorted((sentence.find(h), h) for h in HARNESSES if h in sentence and not (
                    h == "OpenAI Agents SDK" and "the OpenAI Agents SDK" in sentence))
                if len(found) >= 2:
                    first = sentence[:40]
                    n = next((n for n, line in para if first[:20] in line), para[0][0])
                    print("- %s:%d: %s" % (os.path.relpath(path, root), n, ", ".join(h for _, h in found)))
                    print("    %s" % sentence.strip())
    print()
    print("## Figures the root README.md and KNOWN_LIMITS.md state")
    for doc in DOCS:
        path = os.path.join(root, doc)
        if not os.path.isfile(path):
            continue
        for para in prose_paragraphs(path):
            # a paragraph read whole, so "section\n16" is still a section; each figure is reported at its own line
            text, starts = "", []
            for n, line in para:
                starts.append((len(text), n, line))
                text += line + " "
            found = {}
            for fig, pos in figures(text, with_pos=True):
                n, line = [(n, line) for s, n, line in starts if s <= pos][-1]
                found.setdefault((n, line), []).append(fig)
            for (n, line), figs in sorted(found.items()):
                print("- %s:%d: %s" % (doc, n, "; ".join(figs)))
                print("    %s" % line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
