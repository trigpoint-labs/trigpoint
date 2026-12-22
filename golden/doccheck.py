# SPDX-License-Identifier: Apache-2.0
"""Run steps from README.md and AGENTS.md exactly as written, and compare their output with what the docs show.

A doc marks a region with <!-- golden:NAME --> and <!-- /golden:NAME -->. In it, each ```sh block is run, and the
```text block after it is the output the doc promises: each of its lines must equal a line of the real output
(stdout and stderr together), in order, with nothing between them; a line "..." stands for any number of lines,
none included. The whole output must match.

Regions run in order in one bash, in a fresh folder that stands for a new machine's empty folder: HOME is that
folder, the environment holds only PATH, LANG, USER, TMPDIR and the package caches, and nothing of this checkout is
on PATH. One thing is changed, and only one: `git clone URL DIR` is pointed at this checkout instead of URL (a
`git clone` of it when it is a git checkout, as in CI; a plain copy of its files when it is not yet one), so the
steps run on the code under test rather than on whatever the public repository holds.

    python3 golden/doccheck.py REGION [REGION ...] [--keep]

prints a transcript and exits 0 when every block matched, 1 when one did not.
"""
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = ("README.md", "AGENTS.md")
MARK = "@@golden-block %d@@"
KEEP_ENV = ("PATH", "LANG", "LC_ALL", "USER", "LOGNAME", "TMPDIR", "PIP_CACHE_DIR", "PIP_INDEX_URL",
            "PIP_EXTRA_INDEX_URL", "PIP_CERT", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "HTTPS_PROXY", "HTTP_PROXY",
            "NO_PROXY", "https_proxy", "http_proxy", "no_proxy", "XDG_CACHE_HOME")


def regions(root=ROOT):
    """{name: [(sh, expected-or-None), ...]} from the docs."""
    out = {}
    for doc in DOCS:
        with open(os.path.join(root, doc), encoding="utf-8") as f:
            text = f.read()
        for m in re.finditer(r"<!-- golden:([\w-]+) -->\n(.*?)<!-- /golden:\1 -->", text, re.S):
            blocks = []
            for b in re.finditer(r"```(\w*)\n(.*?)```", m.group(2), re.S):
                kind, body = b.group(1), b.group(2)
                if kind == "sh":
                    blocks.append([body, None])
                elif kind == "text":
                    if not blocks or blocks[-1][1] is not None:
                        raise ValueError("%s, region %s: a text block that follows no sh block" % (doc, m.group(1)))
                    blocks[-1][1] = body
                else:
                    raise ValueError("%s, region %s: a ```%s block" % (doc, m.group(1), kind))
            if m.group(1) in out:
                raise ValueError("region %s is in the docs twice" % m.group(1))
            out[m.group(1)] = [tuple(x) for x in blocks]
    return out


def matches(expected, actual):
    """True when the expected lines match the actual ones, "..." standing for any number of lines."""
    exp = expected.rstrip("\n").split("\n") if expected.strip() else []
    act = actual.rstrip("\n").split("\n") if actual.strip() else []
    memo = {}

    def go(i, j):
        if (i, j) in memo:
            return memo[(i, j)]
        if i == len(exp):
            r = j == len(act)
        elif exp[i] == "...":
            r = any(go(i + 1, k) for k in range(j, len(act) + 1))
        else:
            r = j < len(act) and exp[i].rstrip() == act[j].rstrip() and go(i + 1, j + 1)
        memo[(i, j)] = r
        return r
    return go(0, 0)


def clone_line(root):
    """What `git clone URL DIR` becomes: this checkout, cloned or copied."""
    if os.path.isdir(os.path.join(root, ".git")):
        return lambda d: "git clone --quiet %s %s" % (shq(root), d)
    return lambda d: ("python3 -c 'import shutil, sys; shutil.copytree(sys.argv[1], sys.argv[2], symlinks=True, "
                      "ignore=shutil.ignore_patterns(*sys.argv[3:]))' %s %s __pycache__ '*.pyc' .venv venv scratch "
                      "build '*.egg-info' node_modules" % (shq(root), d))


def shq(s):
    return "'" + s.replace("'", "'\\''") + "'"


def point_clones(sh, root):
    to = clone_line(root)
    return re.sub(r"^git clone \S+ (\S+)$", lambda m: to(m.group(1)), sh, flags=re.M)


def stop_own_daemons(work):
    """Stop what the steps started and left running (a daemon.pid file they wrote), by PID, only if it is a
    trigpoint process."""
    for dirpath, _, files in os.walk(work):
        for f in files:
            if f.endswith(".pid"):
                try:
                    with open(os.path.join(dirpath, f)) as fh:
                        pid = int(fh.read().strip())
                    cmd = open("/proc/%d/cmdline" % pid, "rb").read() if os.path.exists("/proc/%d" % pid) else b""
                    if b"trigpoint" in cmd:
                        os.kill(pid, signal.SIGTERM)
                except (OSError, ValueError):
                    pass


def run(names, root=ROOT, keep=False, timeout=900):
    """Run the regions, in order, in one shell. Returns (ok, transcript, failures)."""
    allr = regions(root)
    blocks = []
    for n in names:
        if n not in allr:
            raise KeyError("no region %s in %s" % (n, ", ".join(DOCS)))
        blocks += [(n, sh, exp) for sh, exp in allr[n]]
    work = tempfile.mkdtemp(prefix="golden-")
    script = []
    for i, (_, sh, _) in enumerate(blocks):
        script.append("echo '%s'" % (MARK % i))
        script.append(point_clones(sh, root))
    script.append("echo '%s'" % (MARK % len(blocks)))
    env = {k: os.environ[k] for k in KEEP_ENV if k in os.environ}
    env.setdefault("LANG", "C.UTF-8")
    env["HOME"] = work
    env.setdefault("USER", "golden")
    try:
        p = subprocess.run(["bash", "--noprofile", "--norc", "-c", "exec 2>&1\n" + "\n".join(script)],
                           cwd=work, env=env, stdout=subprocess.PIPE, timeout=timeout)
        out = p.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode("utf-8", "replace") + "\n(timed out)\n"
    finally:
        stop_own_daemons(work)
    parts = re.split(r"^@@golden-block (\d+)@@\n", out, flags=re.M)
    got = {int(parts[k]): parts[k + 1] for k in range(1, len(parts) - 1, 2)}
    failures, transcript = [], []
    for i, (name, sh, exp) in enumerate(blocks):
        actual = got.get(i)
        transcript.append("=== %s, block %d\n$ %s\n%s" % (name, i, sh.strip().replace("\n", "\n$ "),
                                                         actual if actual is not None else "(did not run)\n"))
        if "Traceback (most recent call last)" in (actual or ""):
            failures.append((name, i, "a Python traceback"))
        elif actual is None:
            failures.append((name, i, "the block did not run to its end"))
        elif exp is not None and not matches(exp, actual):
            failures.append((name, i, "the output differs from the doc's:\n--- doc\n%s--- got\n%s" % (exp, actual)))
    if keep:
        transcript.append("(kept %s)" % work)
    else:
        shutil.rmtree(work, ignore_errors=True)
    return not failures, "\n".join(transcript), failures


def main(argv):
    keep = "--keep" in argv
    names = [a for a in argv if a != "--keep"]
    if not names:
        print("regions: " + ", ".join(regions()))
        return 2
    ok, transcript, failures = run(names, keep=keep)
    print(transcript)
    for name, i, why in failures:
        print("FAILED %s block %d: %s" % (name, i, why))
    print("ok" if ok else "%d block(s) failed" % len(failures))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
