#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The sensor sees Hermes's repeated failures. A running door and the scripted upstream; no spend."""
import base64, json, os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream                                   # noqa: E402
import test_core as C                                      # noqa: E402
import test_v05 as V                                       # noqa: E402
from trigpoint_door import core                                      # noqa: E402
from trigpoint_door.sensor import h as ks_h, normalise_result   # noqa: E402

RESULTS = []
BASE = '{"content": "", "total_lines": 0, "file_size": 0, "truncated": false, "is_binary": false, "is_image": false, "error": "File not found: /root/missing-file.txt", "not_found": true}'


def check(name, ok, detail=""):
    RESULTS.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {str(detail)[:300]}"), flush=True)


def hermes_result(i):
    # Hermes's own shape: plain for the first two failures, then its loop note with a growing count
    if i < 3:
        return BASE
    # Hermes's real text (rig, 17 Nov): the loop warning, then its own note
    return BASE + ("\n\n[Tool loop warning: repeated_exact_failure_warning; count=%d; read_file has failed %d times with "
                   "identical arguments. This looks like a loop; inspect the error and change strategy instead of retrying it "
                   "unchanged.]\n\n[hermes note: this is the %dth consecutive identical call to read_file with identical "
                   "arguments returning the same result. Do not repeat it \u2014 change arguments, use a different tool, or "
                   "proceed with what you have.]" % (i, i, i))


def main():
    root = tempfile.mkdtemp(prefix="pl1-")
    up_port = V.free_port()
    up = scripted_upstream.start(up_port)
    try:
        d = os.path.join(root, "loop"); os.makedirs(d)
        run = C.Running(C.make_cfg(d, up_port))
        spec = {"stream": False, "calls": [{"id": "call_1", "name": "read_file", "args": json.dumps({"path": "missing-file.txt"})}]}
        hdr = {"x-test-reply": base64.b64encode(json.dumps(spec).encode()).decode(), "x-stack-session": "pl1-loop"}
        tripped_at = None
        for i in range(40):
            code, data = C.post(run.cfg["port"], "main", C.body(tool_result=None if i == 0 else hermes_result(i)), headers=hdr)
            if C.is_refusal(data):
                tripped_at = i; break
        pauses = [r for r in run.door.log.rows() if r["type"] == "pause"]
        run.stop()
        check("PL1a Hermes's repeated not-found results with its growing loop note pause the agent within 40 turns",
              tripped_at is not None and pauses, {"tripped_at": tripped_at, "reason": pauses[0]["reason"] if pauses else None})
        vecs = [("error: /tmp/a.txt not found", {"path": "/tmp/a.txt"}), ('{"ok": true, "data": "hello world"}', {"q": "hello"}),
                ("plain text\n\n[not a harness note]", {}), (BASE, {"path": "missing-file.txt"})]
        same = [core.result_hash(core.strip_harness_note(t), a) == ks_h(normalise_result(t, a)) for t, a in vecs]
        ok_after = core.result_ok('{"ok": true, "data": 1}\n\ntrailing text')
        not_ok = not core.result_ok(hermes_result(7))
        hs = {core.result_hash(core.strip_harness_note(hermes_result(i)), {"path": "missing-file.txt"}) for i in range(1, 22)}
        check("PL1b2 Hermes's repeated results hash the same once its notes are removed", len(hs) == 1, len(hs))
        check("PL1b results without a harness note hash as before; a JSON success with text after is ok; Hermes's failure isn't",
              all(same) and ok_after and not_ok, {"same": same, "ok_after": ok_after, "not_ok": not_ok})
    finally:
        up.shutdown(); shutil.rmtree(root, ignore_errors=True)
    print(f"{sum(RESULTS)}/{len(RESULTS)} passed")
    return 0 if all(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
