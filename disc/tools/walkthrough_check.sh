#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Run the README's walk-through exactly as written, and check its output.
#
#     bash tools/walkthrough_check.sh [--no-network] [--keep] [--transcript FILE] [--readme FILE]
#
# It takes every ```sh block between <!-- walkthrough:begin --> and <!-- walkthrough:end --> in README.md (each such
# region, in the order they come: the walk-through, and the later sections that go on in its folder) and runs
# them, in order, in one bash, in a fresh temporary folder, with TP set to this checkout and PATH holding only a
# folder with python3 in it (the first block adds $TP/bin). HOME is the temporary folder; USER is the user running
# this script; nothing else is inherited.
#
# The ```text block that follows an ```sh block is the output the README promises. Each of its lines must equal a
# line of the real output (stdout and stderr together), in order, with nothing between them; a line "..." stands for
# any number of lines. The whole output must match. A text block after <!-- walkthrough:unchecked --> is not
# compared. An ```sh block after <!-- walkthrough:network --> is skipped with --no-network; when it runs, its output
# must hold an "exit 0", "exit 1" or "exit 4" line (the leak probe's walled, open or closed-uncontrolled). No block's output may hold a Python traceback.
#
# --keep keeps the temporary folder; --transcript FILE writes what each block printed, to a new file (an existing
# file or a link at FILE is refused); --readme FILE checks another
# copy of the README (the tests use it to show that a drifted README is caught).
# Exit 0 when every block matches, 1 when one does not, 2 when it could not run.
#
# It is a bash script: run it as `bash tools/walkthrough_check.sh` or `./tools/walkthrough_check.sh`. Under sh it
# stops at once, with exit 2, and so it does under bash in its POSIX mode (macOS's /bin/sh is bash run as sh). (The
# walk-through itself runs in any POSIX shell; only this checker needs bash.)
case ":${SHELLOPTS:-}:" in *:posix:*) tp_posix=1 ;; *) tp_posix= ;; esac
if [ -z "${BASH_VERSION:-}" ] || [ -n "$tp_posix" ]; then
    echo "walkthrough_check: this script needs bash, not sh (nor bash run as sh): run it as 'bash tools/walkthrough_check.sh'" >&2
    exit 2
fi
unset tp_posix
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="$(command -v python3)" || { echo "walkthrough_check: no python3 on PATH" >&2; exit 2; }
BASH_BIN="$(command -v bash)"
exec "$PY" - "$ROOT" "$PY" "$BASH_BIN" "$@" <<'PYEOF'
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile

root, py, bash = sys.argv[1:4]
args = sys.argv[4:]
network = "--no-network" not in args
keep = "--keep" in args
transcript = args[args.index("--transcript") + 1] if "--transcript" in args else None
readme_path = args[args.index("--readme") + 1] if "--readme" in args else os.path.join(root, "README.md")
if transcript is not None and os.path.lexists(transcript):
    sys.stderr.write("walkthrough_check: --transcript %s is already there: give a new file's path\n" % transcript)
    sys.exit(2)

with open(readme_path, encoding="utf-8") as f:
    readme = f.read()
regions = re.findall(r"<!-- walkthrough:begin -->\n(.*?)<!-- walkthrough:end -->", readme, re.S)
if not regions:
    sys.exit("walkthrough_check: README.md has no walk-through markers")
body = "".join(regions)

# Blocks: ("sh", text, network?) and ("text", text, checked?), in order.
blocks = []
pending = set()
for mk in re.finditer(r"<!-- walkthrough:(\w+) -->|```(\w*)\n(.*?)```", body, re.S):
    if mk.group(1):
        pending.add(mk.group(1))
        continue
    kind, text = mk.group(2), mk.group(3)
    if kind == "sh":
        blocks.append({"sh": text, "network": "network" in pending, "expect": None})
    elif kind == "text":
        if not blocks or blocks[-1]["expect"] is not None:
            sys.exit("walkthrough_check: a text block that does not follow an sh block")
        blocks[-1]["expect"] = text
        blocks[-1]["checked"] = "unchecked" not in pending
    else:
        sys.exit("walkthrough_check: a ```%s block inside the walk-through" % kind)
    pending = set()
if not blocks:
    sys.exit("walkthrough_check: no sh blocks")


def matches(expect, got):
    """Glob over lines: '...' is any number of lines; every other line must be equal. Anchored at both ends."""
    e = [ln for ln in expect.split("\n")]
    if e and e[-1] == "":
        e.pop()
    memo = {}

    def go(i, j):
        if (i, j) in memo:
            return memo[(i, j)]
        if i == len(e):
            r = j == len(got)
        elif e[i] == "...":
            r = any(go(i + 1, k) for k in range(j, len(got) + 1))
        else:
            r = j < len(got) and got[j] == e[i] and go(i + 1, j + 1)
        memo[(i, j)] = r
        return r

    sys.setrecursionlimit(10000)
    return go(0, 0)


work = tempfile.mkdtemp(prefix="tp-walkthrough-")
pybin = os.path.join(work, ".python-only")
os.mkdir(pybin)
os.symlink(py, os.path.join(pybin, "python3"))
walk = os.path.join(work, "walk")
os.mkdir(walk)
script = ["cd '%s' || exit 2" % walk]
run = []
for i, b in enumerate(blocks):
    if b["network"] and not network:
        continue
    run.append(i)
    script.append("echo '@@walkthrough-block %d@@'" % i)
    script.append(b["sh"])
script.append("echo '@@walkthrough-block end@@'")
with open(os.path.join(work, "walkthrough.sh"), "w") as f:
    f.write("\n".join(script) + "\n")
env = {"HOME": walk, "USER": pwd.getpwuid(os.getuid()).pw_name, "LANG": "C.UTF-8", "TP": root, "PATH": pybin,
       "PYTHONUNBUFFERED": "1"}
r = subprocess.run([bash, "--noprofile", "--norc", os.path.join(work, "walkthrough.sh")], cwd=walk, env=env,
                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
out = r.stdout.decode("utf-8", "replace")

parts, cur = {}, None
for ln in out.split("\n"):
    mm = re.fullmatch(r"@@walkthrough-block ([0-9]+|end)@@", ln)
    if mm:
        cur = mm.group(1)
        parts[cur] = []
    elif cur is not None and cur != "end":
        parts[cur].append(ln)
    elif cur is None and ln:
        parts.setdefault("before", []).append(ln)

bad = []
log = []
for i in run:
    b = blocks[i]
    got = parts.get(str(i))
    first = b["sh"].strip().split("\n")[0]
    if got is None:
        bad.append("block %d (%s) did not run" % (i, first))
        continue
    log.append("$ " + b["sh"].rstrip().replace("\n", "\n$ ") + "\n" + "\n".join(got))
    if any("Traceback (most recent call last)" in ln for ln in got):
        bad.append("block %d (%s): a Python traceback" % (i, first))
    if b["network"] and not any(re.fullmatch(r"exit [014]", ln) for ln in got):
        bad.append("block %d (%s): no 'exit 0', 'exit 1' or 'exit 4' line" % (i, first))
    if b["expect"] is not None and b.get("checked", True) and not matches(b["expect"], got):
        bad.append("block %d (%s): the output does not match the README\n--- README:\n%s--- got:\n%s"
                   % (i, first, b["expect"], "\n".join(got)))
if "end" not in parts:
    bad.append("the walk-through stopped before its end")
if parts.get("before"):
    bad.append("output before the first block: %s" % parts["before"])

if transcript:
    # a new file only: never over a file, and never through a link (the rule every output of these tools keeps)
    with open(transcript, "x", encoding="utf-8") as f:
        f.write("\n\n".join(log) + "\n")
skipped = len(blocks) - len(run)
if keep:
    print("kept %s" % work)
else:
    shutil.rmtree(work, ignore_errors=True)
for x in bad:
    print("walkthrough_check: " + x)
print("walkthrough_check: %d of %d blocks run%s, %d bad" % (len(run), len(blocks),
      " (%d network block skipped)" % skipped if skipped else "", len(bad)))
sys.exit(1 if bad else 0)
PYEOF
