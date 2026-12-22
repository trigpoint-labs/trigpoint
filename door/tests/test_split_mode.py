# SPDX-License-Identifier: Apache-2.0
"""Split mode: hard limits pause while the sensor stays in watch. No model, no spend.

  python3 -I tests/test_split_mode.py
Pass lines, written before the runs:
  S1 mode=pause, sensor_mode=watch: a day cap of US$0.50 pauses the agent by call 11 (US$0.05 a call).
  S2 same config: a sensor gate asking to pause writes one would_pause row and opens no pause; calls keep flowing.
  S3 sensor_mode left out: it follows mode (old configs behave as before): the same sensor gate opens a pause.
"""
import os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream                                   # noqa: E402
from test_v05 import make_cfg, Running, post, oai, spec_hdr, rows, free_port   # noqa: E402

RES = {}


def report(name, ok, detail):
    RES[name] = ok
    print(("PASS " if ok else "FAIL ") + name + ": " + str(detail), flush=True)


class FakeSensor:
    progress_kind = None
    reading = None

    def observe(self, ev):
        pass

    def gate(self):
        return {"action": "pause", "reason": "test loop"}

    def vector(self):
        return {}


def main():
    root = tempfile.mkdtemp()
    up_port = free_port()
    up = scripted_upstream.start(up_port)
    usage = {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20, "cost": 0.05}

    d = os.path.join(root, "s1"); os.makedirs(d)
    cfg = make_cfg(d, up_port, mode="pause", sensor_mode="watch", agent_extra={"jobs": {}, "envelope": {"per_day_usd": 0.5}})
    run = Running(cfg)
    stop = None
    for c in range(40):
        _, data = post(cfg["port"], "main", oai([{"role": "user", "content": "d" + str(c)}]), headers=spec_hdr({"text": "ok", "usage": usage}))
        if b"[trigpoint-door]" in data:
            stop = c; break
    report("S1", stop is not None and stop <= 11, {"day_cap_stopped_at_call": stop})
    run.stop()

    d = os.path.join(root, "s2"); os.makedirs(d)
    cfg = make_cfg(d, up_port, mode="pause", sensor_mode="watch", agent_extra={"jobs": {}})
    run = Running(cfg)
    run.door.sensor = lambda a, t: FakeSensor()
    r1 = run.door._feed("twin", "main", {"kind": "result"})
    r2 = run.door._feed("twin", "main", {"kind": "result"})
    _, data = post(cfg["port"], "main", oai([{"role": "user", "content": "after"}]), headers=spec_hdr({"text": "ok", "usage": usage}))
    wp = [r for r in rows(run.door, "would_pause") if r.get("tree") == "main"]   # the later call makes its own tree
    report("S2", r1 is None and r2 is None and not run.door.active and len(wp) == 1 and b"[trigpoint-door]" not in data,
           {"would_pause_rows": len(wp), "active_pauses": len(run.door.active)})
    run.stop()

    d = os.path.join(root, "s3"); os.makedirs(d)
    cfg = make_cfg(d, up_port, mode="pause", agent_extra={"jobs": {}})
    run = Running(cfg)
    run.door.sensor = lambda a, t: FakeSensor()
    r = run.door._feed("twin", "main", {"kind": "result"})
    report("S3", r is not None and len(run.door.active) == 1, {"pause_id": r})
    run.stop()

    up.shutdown()
    shutil.rmtree(root, ignore_errors=True)
    ok = bool(RES) and all(RES.values())
    print("ALL PASS" if ok else "SOME FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
