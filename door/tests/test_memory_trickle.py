#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Memory under bodies trickled in. A door child process and the scripted upstream; no spend.

D7a one connection trickling a 4 MiB body 8 bytes at a time: the door's map count rises by under 100 and its resident
    memory by under 64 MiB, and the call is answered (forwarded)
D7b the same for a 512 KiB body 1 byte at a time
"""
import json, os, shutil, socket, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream                                   # noqa: E402
import test_v05 as V                                       # noqa: E402
import test_memory_inflight as D5                             # noqa: E402
import test_memory_error_replies as D6                             # noqa: E402

RESULTS = []
MiB = 1024 * 1024


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {str(detail)[:400]}"), flush=True)


def maps(pid):
    try:
        with open(f"/proc/{pid}/maps") as f:
            return sum(1 for _ in f)
    except OSError:
        return 0


def body_of(size):
    pre = json.dumps({"model": "scripted-1", "messages": [{"role": "user", "content": "t"}]})[:-1] + ',"pad":"'
    return (pre + "p" * (size - len(pre) - 2) + '"}').encode()


def trickle(pid, port, size, step, seen):
    raw = body_of(size)
    m0, r0 = maps(pid), D5.rss(pid)
    peak_m, peak_r = [m0], [r0]
    stop = []
    def sample():
        while not stop:
            peak_m[0] = max(peak_m[0], maps(pid)); peak_r[0] = max(peak_r[0], D5.rss(pid)); time.sleep(0.05)
    sm = threading.Thread(target=sample); sm.start()
    n0 = len(seen)
    s = socket.create_connection(("127.0.0.1", port), timeout=120)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    t0 = time.time()
    try:
        s.sendall(D6.head(port, len(raw), "x-stack-session: trickle%d\r\n" % step))
        for i in range(0, len(raw), step):
            s.sendall(raw[i:i + step])
        got = b""
        while b"\r\n\r\n" not in got:
            p = s.recv(65536)
            if not p:
                break
            got += p
    except OSError as e:
        got = ("ERR " + type(e).__name__).encode()
    finally:
        s.close()
    el = time.time() - t0
    time.sleep(0.5)
    stop.append(1); sm.join()
    return {"maps_up": peak_m[0] - m0, "rss_up_MiB": round((peak_r[0] - r0) / MiB), "secs": round(el, 1),
            "answered": b" 200 " in got.split(b"\r\n")[0], "forwarded": len(seen) - n0}


def main():
    root = tempfile.mkdtemp(prefix="sp9d7-")
    up_port = V.free_port()
    up = scripted_upstream.start(up_port)
    try:
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, fsync=False)
        cp = os.path.join(d, "cfg.json"); json.dump(cfg, open(cp, "w"))
        p = D5.child(cp)
        try:
            D5.wait_up(cfg["port"])
            D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "warm"}]))
            a = trickle(p.pid, cfg["port"], 4 * MiB, 8, up.seen)
            b = trickle(p.pid, cfg["port"], 512 * 1024, 1, up.seen)
        finally:
            p.kill(); p.wait()
        for name, r in (("D7a 4 MiB at 8 bytes a piece", a), ("D7b 512 KiB at 1 byte a piece", b)):
            check(name + ": under 100 maps and 64 MiB more, then answered",
                  r["maps_up"] < 100 and r["rss_up_MiB"] < 64 and r["answered"] and r["forwarded"] == 1, r)
    finally:
        up.shutdown(); shutil.rmtree(root, ignore_errors=True)

    fails = sum(not ok for _, ok in RESULTS)
    print(f"{len(RESULTS) - fails}/{len(RESULTS)} passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
