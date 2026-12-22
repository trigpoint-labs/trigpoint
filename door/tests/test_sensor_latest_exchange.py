#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Results matched to their calls when a harness resends only its latest exchange. A running door and
the scripted upstream; no spend."""
import base64, json, os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream                                   # noqa: E402
import test_core as C                                      # noqa: E402
import test_v05 as V                                       # noqa: E402

RESULTS = []
TOOLS = [{"type": "function", "function": {"name": "Read", "parameters": {"type": "object"}}}]


def check(name, ok, detail=""):
    RESULTS.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {str(detail)[:300]}"), flush=True)


def hdr(spec, sess):
    # no session header: the door tells conversations apart by their messages, as it did for Claude Code on the rig
    # (a session header pins one conversation, and the bench then can't see the problem; first draft's mistake)
    return {"x-test-reply": base64.b64encode(json.dumps(spec).encode()).decode()}


def turn_body(k, ids):
    # Claude Code -p's shape (seen on the rig): the opening task, then ONE assistant turn holding every call so far and
    # every result so far after it, so the "results after the last assistant turn" grow by one each turn
    msgs = [{"role": "user", "content": "Read the file the tool names."}]
    if ids:
        msgs.append({"role": "assistant", "content": None, "tool_calls": [{"id": i, "type": "function",
                     "function": {"name": "Read", "arguments": json.dumps({"file_path": "/w/missing.txt"})}} for i in ids]})
        msgs += [{"role": "tool", "tool_call_id": i, "content": "Error: File does not exist."} for i in ids]
    return {"model": "scripted-1", "messages": msgs, "tools": TOOLS, "stream": False}


def result_tools(door, agent="twin"):
    return [r["ev"].get("tool") for r in door.log.rows() if r["type"] == "sev" and r["ev"].get("type") == "result"]


def main():
    root = tempfile.mkdtemp(prefix="pl2-")
    up_port = V.free_port()
    up = scripted_upstream.start(up_port)
    try:
        d = os.path.join(root, "a"); os.makedirs(d)
        run = C.Running(C.make_cfg(d, up_port))
        ids = []
        for k in range(1, 7):
            cid = "toolu_%02d_fresh" % k
            spec = {"stream": False, "calls": [{"id": cid, "name": "Read", "args": json.dumps({"file_path": "/w/missing.txt"})}]}
            C.post(run.cfg["port"], "main", turn_body(k, list(ids)), headers=hdr(spec, "pl2"))
            ids.append(cid)
        tools = result_tools(run.door)
        # (b) an id the door never issued stays unknown
        C.post(run.cfg["port"], "main", turn_body(9, ["never_issued_id"]), headers=hdr({"stream": False, "text": "ok"}, "pl2"))
        tools_b = result_tools(run.door)
        run.stop()
        check("PL2a' Claude Code's shape: one result event per real result (5 for 5), each matched to its tool",
              len(tools) == 5 and all(t == "Read" for t in tools), {"n": len(tools), "tools": tools})
        check("PL2b a result id the door never issued stays unknown", tools_b[-1] == "unknown", tools_b[-3:])
        # (b) one agent's ids never match another agent's calls
        d = os.path.join(root, "b"); os.makedirs(d)
        cfg = C.make_cfg(d, up_port)
        run = C.Running(cfg)
        run.door.call_ids[("someone-else", "toolu_x")] = "c-other"
        run.door.calls[("someone-else", "c-other")]["toolu_x"] = ("Write", "s", "{}")
        got = run.door._take_call("twin", "c-mine", {}, "toolu_x")
        kept = "toolu_x" in run.door.calls[("someone-else", "c-other")]
        run.stop()
        check("PL2b2 another agent's pending call is never matched", got == (None, None, None) and kept, (got, kept))
        # (d) bounded: 500 made-up conversations
        d = os.path.join(root, "c"); os.makedirs(d)
        run = C.Running(C.make_cfg(d, up_port))
        for i in range(500):
            spec = {"stream": False, "calls": [{"id": "id%d" % i, "name": "Read", "args": "{}"}]}
            C.post(run.cfg["port"], "main", {"model": "scripted-1", "messages": [{"role": "user", "content": "c%d" % i}], "tools": TOOLS},
                   headers=hdr(spec, "s%d" % i))
        n_idx = sum(1 for k in run.door.call_ids if k[0] == "twin")
        run.stop()
        check("PL2d the call-id index stays bounded with the conversations (500 made up)", n_idx <= 200 * 1 + 1, n_idx)
    finally:
        up.shutdown(); shutil.rmtree(root, ignore_errors=True)
    print(f"{sum(RESULTS)}/{len(RESULTS)} passed")
    return 0 if all(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
