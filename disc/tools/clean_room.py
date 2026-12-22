#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""PREREG D6: run trigpoint-verify the way a stranger with only Python would.

    python3 tools/clean_room.py FIXTURES [--python python3.11]

FIXTURES is a directory written by tools/make_fixture.py. This script:
  - makes a virtual environment with no pip in it (python -m venv --without-pip), so nothing can be installed;
  - copies only trigpoint_disc/, bin/trigpoint-verify and bin/trigpoint-witness into a fresh directory, as a
    checkout would hold them;
  - runs every check with PATH set to the venv's bin alone (so no ssh-keygen, git or anything else), HOME set to
    an empty directory, and, where `unshare` can do it, inside a new network namespace with no network at all;
  - prints one line per file: the result, the first failure, and the time taken;
  - then runs the witness client there too: a new key, trust the example's logs, and cosign its record log's
    checkpoints in turn.
It exits non-zero if any file gives a result other than the one expected.
"""
import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("fixtures")
    ap.add_argument("--python", default=sys.executable)
    a = ap.parse_args()
    fx = os.path.abspath(a.fixtures)
    work = tempfile.mkdtemp(prefix="tp-clean-")
    bad = 0
    try:
        venv = os.path.join(work, "venv")
        subprocess.run([a.python, "-m", "venv", "--without-pip", venv], check=True)
        co = os.path.join(work, "checkout")
        os.makedirs(os.path.join(co, "bin"))
        shutil.copytree(os.path.join(ROOT, "trigpoint_disc"), os.path.join(co, "trigpoint_disc"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(os.path.join(ROOT, "bin", "trigpoint-verify"), os.path.join(co, "bin"))
        shutil.copy(os.path.join(ROOT, "bin", "trigpoint-witness"), os.path.join(co, "bin"))
        home = os.path.join(work, "home")
        os.makedirs(home)
        env = {"PATH": os.path.join(venv, "bin"), "HOME": home, "LANG": "C.UTF-8"}
        py = os.path.join(venv, "bin", "python")
        prefix = []
        if shutil.which("unshare") and subprocess.run(["unshare", "-rn", "true"]).returncode == 0:
            prefix = [shutil.which("unshare"), "-rn", "--"]
        probe = subprocess.run(prefix + [py, "-I", "-c", "import shutil, sys, socket\n"
                                         "print(sys.version.split()[0], shutil.which('ssh-keygen'), "
                                         "shutil.which('git'), shutil.which('pip'))\n"
                                         "s = socket.socket()\n"
                                         "try:\n    s.connect(('1.1.1.1', 443)); print('network: yes')\n"
                                         "except OSError as e:\n    print('network: no (%s)' % e.strerror)\n"],
                               env=env, capture_output=True, text=True)
        print("clean room: python, ssh-keygen, git, pip on PATH =", probe.stdout.strip().replace("\n", "; "))
        print("namespace:", " ".join(prefix) or "(unshare not available: network not cut)")
        wkey = os.path.join(fx, "example-witness.vkey")
        okey = os.path.join(fx, "example-owner.vkey")
        with open(wkey, encoding="utf-8") as f:            # the witness's public key as plain base64: a key that
            import base64                                   # is well formed but is not the owner's
            other = base64.b64encode(base64.b64decode(f.read().strip().split("+", 2)[2])[1:]).decode()
        cases = [("example.disc", ["--witness", wkey], "witnessed", None),
                 ("example.disc", [], "unanchored", None),
                 ("example.disc", ["--owner", okey], "consistent-unwitnessed", None),
                 ("example.disc", ["--owner", okey, "--witness", wkey], "witnessed", None),
                 ("example.disc", ["--owner", other], "diverged", "not the key you pinned"),
                 ("example.disc", ["--owner", wkey], "could not run", "type 0x01"),     # VER-7: exit 2
                 ("d3/cut.disc", ["--witness", wkey], "unanchored", None),
                 ("d3/cut.disc", ["--witness", wkey, "--known", os.path.join(fx, "d3", "latest-record.note")],
                  "diverged", "is behind")]
        for f in sorted(glob.glob(os.path.join(fx, "d4", "*.disc"))):
            cls = os.path.basename(f)[:-5].split("-", 2)[2]
            cases.append((os.path.relpath(f, fx), [], "fails", cls))
        for f in sorted(glob.glob(os.path.join(fx, "d5", "*.disc"))):
            part = os.path.basename(f).split("-")[0]
            cases.append((os.path.relpath(f, fx), [], "fails", "not a Trigpoint disc: " + part))
        sr = os.path.join(fx, "sealed-run", "example-sealed-run.disc")
        if os.path.exists(sr):                                          # the sealed-run profile
            cases.append(("sealed-run/example-sealed-run.disc", [], "unanchored", "sealed-run first failing: none"))
            cases.append(("sealed-run/example-sealed-run.disc", ["--owner", os.path.join(fx, "sealed-run", "owner.vkey")],
                          "consistent-unwitnessed", "sealed-run first failing: none"))
        for f in sorted(glob.glob(os.path.join(fx, "sealed-run-d5", "*.disc"))):
            part = os.path.basename(f).split("-")[0]
            cases.append((os.path.relpath(f, fx), [], "fails", "not a Trigpoint disc: " + part))
        if os.path.exists(os.path.join(fx, "sealed-run-tamper", "expected.json")):
            with open(os.path.join(fx, "sealed-run-tamper", "expected.json"), encoding="utf-8") as f:
                for name, e in sorted(json.load(f).items()):
                    cases.append((os.path.join("sealed-run-tamper", name), [], e["result"],
                                  "sealed-run first failing: %s" % (e["first_failing"] or "none")))
        if os.path.exists(os.path.join(fx, "fixture-100k.disc")):
            cases.append(("fixture-100k.disc", ["--witness", wkey], "witnessed", None))
            known = glob.glob(os.path.join(fx, "d2", "known-*.note"))
            for f in sorted(glob.glob(os.path.join(fx, "d2", "kept-*.disc"))):
                cases.append((os.path.relpath(f, fx), [], "fails", None))
            for f in sorted(glob.glob(os.path.join(fx, "d2", "rewritten-*.disc"))):
                cases.append((os.path.relpath(f, fx), [], "unanchored", None))
                cases.append((os.path.relpath(f, fx), ["--known", known[0]], "diverged", None))
        for rel, extra, want, mark in cases:
            t0 = time.time()
            r = subprocess.run(prefix + [py, "-I", os.path.join(co, "bin", "trigpoint-verify"),
                                         os.path.join(fx, rel)] + extra, env=env, capture_output=True, text=True,
                               cwd=home)
            dt = time.time() - t0
            lines = r.stdout.splitlines()
            result = lines[-1].split(": ", 1)[1] if lines and lines[-1].startswith("result: ") else "?"
            first = next((x for x in lines if x.startswith("fails: ")), "")
            if want == "could not run":                    # a pin that is not well formed: no result, exit 2
                result = "could not run" if r.returncode == 2 and not lines else result
                ok = result == want and mark in r.stderr
                r = subprocess.CompletedProcess(r.args, r.returncode, r.stdout, "")
            else:
                ok = result == want and (mark is None or mark in r.stdout) and not r.stderr
            bad += not ok
            print("%s %-58s %-24s %5.1fs  %s" % ("ok  " if ok else "BAD ", rel + (" " + " ".join(
                os.path.basename(x) for x in extra) if extra else ""), result, dt, first[:110]))
            if r.stderr:
                print("     stderr:", r.stderr.strip()[:300])
        # the witness client, in the same room
        wbin = os.path.join(co, "bin", "trigpoint-witness")
        state, key = os.path.join(home, "wstate"), os.path.join(home, "w.key")
        ex = os.path.join(fx, "example.disc")
        # a witness's state folder is made by init, the one command that makes it (it writes the marker every other
        # command looks for)
        steps = [["init", state], ["keygen", "witness.cleanroom.example.invalid", key],
                 ["trust", state, "--disc", ex]]
        held, lines = 0, b""
        for s in (1, 10, 20, 30):
            steps.append(("request", s, held))
            held = s
        t0 = time.time()
        for st in steps:
            if st[0] == "request":
                r = subprocess.run(prefix + [py, "-I", wbin, "request", ex, "--log", "record", "--size", str(st[1]),
                                             "--old", str(st[2])], env=env, capture_output=True, cwd=home)
                if r.returncode == 0:
                    r = subprocess.run(prefix + [py, "-I", wbin, "cosign", state, "--key", key], input=r.stdout,
                                       env=env, capture_output=True, cwd=home)
                    lines += r.stdout
            else:
                r = subprocess.run(prefix + [py, "-I", wbin] + st, env=env, capture_output=True, cwd=home)
            good = r.returncode == 0
            bad += not good
            print("%s trigpoint-witness %-48s %s" % ("ok  " if good else "BAD ", " ".join(map(str, st))[:48],
                                                     (r.stderr or b"").decode()[:100].strip()))
        n = lines.count("\u2014 witness.cleanroom.example.invalid ".encode())
        bad += n != 4
        print("%s witness client: %d cosignature lines in %.1fs" % ("ok  " if n == 4 else "BAD ", n,
                                                                   time.time() - t0))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("%d bad" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
