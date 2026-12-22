#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The door refuses what would let the upstream reach past it. No model, no spend: the scripted upstream from test_v05.

- a body asking the upstream to reach the web, run its own tools, or answer with another model is refused and never
  forwarded (plugins, web_search_options, models, route, transforms, mcp_servers, container, any case; non-function
  tools; anthropic server tools; a query string other than beta=true);
- a plain Hermes-shaped body, function tools, and ?beta=true on the anthropic shape are still forwarded;
- a reply from a model that isn't the sealed brain is never delivered whole: its held last piece is withheld.
"""
import json, os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream                                   # noqa: E402
import test_v05 as V                                       # noqa: E402
from trigpoint_door import lift as liftmod, brain as brainmod   # noqa: E402

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {detail}"), flush=True)


def main():
    root = tempfile.mkdtemp(prefix="door-b48-")
    up_port = V.free_port()
    up = scripted_upstream.start(up_port)
    try:
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        fn_tool = {"type": "function", "function": {"name": "read_file", "parameters": {"type": "object"}}}
        bad = {
            "plugins": V.oai([{"role": "user", "content": "a"}], plugins=[{"id": "web"}]),
            "Plugins (case)": V.oai([{"role": "user", "content": "a"}], Plugins=[{"id": "web"}]),
            "web_search_options": V.oai([{"role": "user", "content": "a"}], web_search_options={}),
            "models (fallback)": V.oai([{"role": "user", "content": "a"}], models=["other/model"]),
            "route": V.oai([{"role": "user", "content": "a"}], route="fallback"),
            "transforms": V.oai([{"role": "user", "content": "a"}], transforms=["middle-out"]),
            "a non-function tool": V.oai([{"role": "user", "content": "a"}], tools=[{"type": "web_search"}]),
        }
        for name, body in bad.items():
            n0 = len(up.seen)
            code, data = V.post(cfg["port"], "main", body)
            refused = len(up.seen) == n0 and b"[trigpoint-door]" in data
            check(f"refused, not forwarded: {name}", refused, (code, data[:200]))
        n0 = len(up.seen)
        code, data = V.post(cfg["port"], "main", V.oai([{"role": "user", "content": "a"}]), query="x=1")
        check("refused, not forwarded: a query string", len(up.seen) == n0 and b"[trigpoint-door]" in data, (code, data[:200]))
        n0 = len(up.seen)
        code, data = V.post(cfg["port"], "main", None, path="messages", anth_auth=True,
                            raw=json.dumps(V.anth_body([{"role": "user", "content": "a"}],
                                                       tools=[{"type": "web_search_20250305", "name": "web_search"}])).encode())
        check("refused, not forwarded: an anthropic server tool", len(up.seen) == n0 and b"[trigpoint-door]" in data, (code, data[:200]))
        # controls: these still go through
        n0 = len(up.seen)
        code, data = V.post(cfg["port"], "main", V.oai([{"role": "user", "content": "b"}], tools=[fn_tool], temperature=0.2))
        check("forwarded: a plain body with function tools", len(up.seen) == n0 + 1 and code == 200 and b"[trigpoint-door]" not in data,
              (code, data[:200]))
        n0 = len(up.seen)
        code, data = V.post(cfg["port"], "main", None, path="messages", anth_auth=True, query="beta=true",
                            raw=json.dumps(V.anth_body([{"role": "user", "content": "c"}],
                                                       tools=[{"name": "mine", "input_schema": {"type": "object"}}])).encode())
        check("forwarded: the anthropic shape with ?beta=true and its own tool", len(up.seen) == n0 + 1 and code == 200, (code, data[:200]))
        run.stop()

        # an unsealed brain's answer is never delivered whole
        delivered_whole = 0
        for i in range(10):
            dd = tempfile.mkdtemp(dir=root)
            brain2 = {"allow": ["scripted-1"]}
            cfg2 = V.make_cfg(dd, up_port, agent_extra={"brain": brain2})
            run2 = V.Running(cfg2)
            V.admin(dd, {"cmd": "seal_brain", "token": liftmod.make_claims(run2.door.lift_key, {
                "kind": "brain_seal", "agent": "twin", "brain": brainmod.brain_hash(brain2)})})
            V.post(cfg2["port"], "main", V.oai([{"role": "user", "content": "a"}]))
            stream = i % 2 == 0
            try:
                code, data = V.post(cfg2["port"], "main", V.oai([{"role": "user", "content": "b"}], stream=stream),
                                    headers=V.spec_hdr({"text": "the whole answer", "model": "cheaper-model-x", "stream": stream}))
                whole = (b"[DONE]" in data) if stream else data.rstrip().endswith(b"}")
            except Exception:
                whole = False                       # cut short: the client saw an incomplete reply
            delivered_whole += whole
            mism = [r for r in run2.door.log.rows() if r["type"] == "brain_mismatch"]
            if not mism:
                delivered_whole += 100              # the control: the mismatch must actually have been seen
            run2.stop(); shutil.rmtree(dd, ignore_errors=True)
        check("an answer from an unsealed brain is never delivered whole (10 of 10, plain and streamed)", delivered_whole == 0,
              delivered_whole)
    finally:
        up.shutdown(); shutil.rmtree(root, ignore_errors=True)
    fails = sum(not ok for _, ok, _ in RESULTS)
    print(f"{len(RESULTS) - fails}/{len(RESULTS)} passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
