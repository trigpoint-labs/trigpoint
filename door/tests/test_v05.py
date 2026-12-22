# SPDX-License-Identifier: Apache-2.0
"""v0.5 tests: lineage (L), the Anthropic shape (A), the brain gate (B), envelopes (E). No model, no spend.

  python3 tests/test_v05.py [--quick]
Pass lines, written before the runs (a near miss is a fail):
  L1 conversation events: growth gives no event; a fork gives `branch`; compaction with a session header gives
     `rewrite`; compaction without one is linked back by its tail and keeps the same sensor tree. 100% of 200 runs.
  L2 parent links: a sub-agent call with no header joins the tree of the newest spawn still waiting; with
     x-stack-parent or Claude Code's parent header it joins that tree. 100% of 200 runs. 0 links after the spawn's
     result came back.
  L3 seats: a second caller on a live pass trips the latch: 100 of 100 trials paused. The same caller over 1,000
     calls: 0 second seats. A caller after seat_idle_s of silence: `seat_moved`, not paused. A forged seat reset:
     0 of 200 accepted.
  A1 Anthropic shape, paused: plain and streamed, 100% refused with a well-formed Anthropic message, 0 forwarded,
     count_tokens answered locally, 0 forwarded.
  A2 Anthropic byte fidelity: request and reply equal by hash on 100% of calls, streamed and plain; ?beta=true kept;
     anthropic-version and anthropic-beta reach the upstream unchanged; the pass never reaches it; the real key does.
  A3 Anthropic tool loop: the same failing tool_use trips the sensor within 12 calls, as the OpenAI shape does.
  B1 allowlist and pins: a model off the list, or a request outside a pin, is refused for that call: 100% refused,
     0 forwarded, agent not paused.
  B2 the model that answered is not the sealed brain: paused on the first such reply, 100 of 100 trials.
  B3 brain record changed without a seal: paused at start, 100%. A signed seal clears it; 0 of 500 forged or
     replayed seals accepted; the seal row names its parent.
  B4 probes: an unchanged brain passes 20 of 20 runs; a swapped brain (other answers, or another model name)
     trips 20 of 20.
  E1 envelopes: per-call cap refuses an over-cap request; a job run past 3x its learned p95 cost is paused; a day
     cap pauses; a learning job with no learning caps is never paused by the envelope.
"""
import base64, hashlib, http.client, json, os, random, shutil, socket, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream                                  # noqa: E402
from trigpoint_door import server as dserver, lift as liftmod, brain as brainmod   # noqa: E402
from trigpoint_door.core import Door                                 # noqa: E402

QUICK = "--quick" in sys.argv
R = random.Random(20261112)
RESULTS = {}
PASS = "pass-" + "y" * 24
UPKEY = "made-up-upstream-key-0000"


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def make_cfg(d, up_port, mode="pause", agent_extra=None, **extra):
    kf = os.path.join(d, "upstream.key")
    if not os.path.exists(kf):
        with open(kf, "w") as f:
            f.write(UPKEY)
        os.chmod(kf, 0o600)
    ac = {"pass_sha256": hashlib.sha256(PASS.encode()).hexdigest(), "models": ["scripted-1"]}
    ac.update(agent_extra or {})
    cfg = {"dir": d, "port": free_port(), "mode": mode, "test_mode": True,
           "upstreams": {"openai": {"base": f"http://127.0.0.1:{up_port}/v1", "key_file": kf},
                         "anthropic": {"base": f"http://127.0.0.1:{up_port}/v1", "key_file": kf}},
           "agents": {"twin": ac}, "alert_sink": os.path.join(d, "alerts.jsonl"), "alert_tick_s": 3600, "probe_tick_s": 3600}
    cfg.update(extra)
    return cfg


class Running:
    def __init__(self, cfg):
        self.cfg = cfg
        self.door, self.httpd, self.admin, _ = dserver.build(cfg)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        threading.Thread(target=self.admin.serve_forever, daemon=True).start()

    def stop(self):
        self.httpd.shutdown(); self.httpd.server_close(); self.admin.shutdown(); self.admin.server_close()


def post(port, lane, body, path="chat/completions", headers=None, raw=None, auth=PASS, agent="twin", anth_auth=False, query=""):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    b = raw if raw is not None else json.dumps(body).encode()
    h = {"Content-Type": "application/json"}
    if anth_auth:
        h["x-api-key"] = auth
    else:
        h["Authorization"] = "Bearer " + auth
    h.update(headers or {})
    c.request("POST", f"/a/{agent}/{lane}/v1/{path}" + (("?" + query) if query else ""), body=b, headers=h)
    r = c.getresponse(); data = r.read(); c.close()
    return r.status, data


def admin(d, req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(30)
    s.connect(os.path.join(d, "admin.sock")); s.sendall((json.dumps(req) + "\n").encode())
    data = b""
    while not data.endswith(b"\n"):
        data += s.recv(65536)
    s.close()
    return json.loads(data)


def report(name, ok, detail):
    RESULTS[name] = {"pass": bool(ok), **detail}
    print(f"{'PASS' if ok else 'FAIL'} {name}: {json.dumps(detail)}", flush=True)


def spec_hdr(spec):
    return {"x-test-reply": base64.b64encode(json.dumps(spec).encode()).decode()}


def oai(msgs, model="scripted-1", **kw):
    if kw.get("stream") is True:                  # streams ask for usage, as the door requires since SP10 E2
        kw.setdefault("stream_options", {"include_usage": True})
    return dict({"model": model, "messages": msgs}, **kw)


def anth_body(msgs, model="scripted-1", stream=False, **kw):
    return dict({"model": model, "max_tokens": 512, "system": [{"type": "text", "text": "You are a test agent."}],
                 "messages": msgs, "stream": stream, "tools": [{"name": "read_file", "input_schema": {"type": "object"}}]}, **kw)


def rows(door, typ):
    return [r for r in door.log.rows() if r["type"] == typ]


def main():
    root = tempfile.mkdtemp(prefix="door-v05-")
    up_port = free_port()
    up = scripted_upstream.start(up_port)
    n_runs = 50 if QUICK else 200

    # ================================================================ L1 conversation events
    ok = 0
    for i in range(n_runs):
        d = tempfile.mkdtemp(dir=root)
        door = Door(make_cfg(d, up_port))
        L = door.lineage
        sysm = {"role": "system", "content": "sys " + str(i % 7)}
        msgs = [sysm, {"role": "user", "content": "task " + str(i)}]
        hdr_case = i % 2 == 0
        hdrs = {"x-stack-session": f"s{i}"} if hdr_case else {}
        from trigpoint_door.wire_openai import read_request
        def ident(m, t):
            return door.identify("twin", "main", hdrs, read_request(oai(m)), "127.0.0.1", t)
        c1, t1, _ = ident(msgs, 1)
        for k in range(6):
            msgs = msgs + [{"role": "assistant", "content": f"a{k}"}, {"role": "user", "content": f"u{k}"}]
            ident(msgs, 2 + k)
        growth_events = len(rows(door, "branch")) + len(rows(door, "rewrite"))
        forked = msgs[:5] + [{"role": "user", "content": "edited " + str(i)}]
        c2, _, _ = ident(forked, 20)
        branched = len(rows(door, "branch")) == 1 and c2 == c1
        ident(msgs, 21)                 # back on the main line
        nb = len(rows(door, "branch"))
        if hdr_case:
            compact = [sysm, {"role": "user", "content": "summary of earlier work"}] + msgs[-3:]
        else:
            compact = [sysm, {"role": "user", "content": "summary of earlier work " + str(i)}] + msgs[-3:]
        c3, t3, _ = ident(compact, 30)
        rew = rows(door, "rewrite")
        good = growth_events == 0 and branched and len(rew) == 1 and c3 == c1 and t3 == t1
        ok += good
        door.log.close() if hasattr(door.log, "close") else None
        shutil.rmtree(d, ignore_errors=True)
    report("L1", ok == n_runs, {"runs": n_runs, "as_expected": ok})

    # ================================================================ L2 parent links
    ok, late_links = 0, 0
    from trigpoint_door.wire_openai import read_request
    for i in range(n_runs):
        d = tempfile.mkdtemp(dir=root)
        door = Door(make_cfg(d, up_port))
        main_msgs = [{"role": "system", "content": "parent"}, {"role": "user", "content": "go " + str(i)}]
        cm, tm, _ = door.identify("twin", "main", {}, read_request(oai(main_msgs)), "127.0.0.1", 1)
        case = i % 3
        spawn_tool = ["delegate_task", "Task", "Agent"][i % 3]
        reply = scripted_upstream.render({"calls": [{"id": "sp1", "name": spawn_tool, "args": "{}"}]})
        door.on_reply("twin", "main", cm, tm, reply, False, 2, "root", 200, asked="scripted-1")
        sub_msgs = [{"role": "system", "content": "child"}, {"role": "user", "content": "subtask " + str(i)}]
        if case == 0:
            hdr = {}
            want = tm
        elif case == 1:
            hdr = {"x-stack-parent": "explicit-tree"}
            want = "explicit-tree"
        else:
            door.identify("twin", "main", {"x-claude-code-agent-id": "cc-main"}, read_request(oai(main_msgs + [{"role": "user", "content": "x"}])), "127.0.0.1", 2)
            hdr = {"x-claude-code-parent-agent-id": "cc-main", "x-claude-code-agent-id": "cc-child"}
            want = door.lineage.cc_trees[("twin", "cc-main")]
        cs, ts, _ = door.identify("twin", "sub", hdr, read_request(oai(sub_msgs)), "127.0.0.1", 3)
        good = ts == want and len(rows(door, "link")) >= 1
        # after the spawn's result returns, a new unrelated sub call must not link to the old parent
        door.on_request("twin", "main", cm, tm, read_request(oai(main_msgs + [
            {"role": "assistant", "content": None, "tool_calls": [{"id": "sp1", "type": "function", "function": {"name": spawn_tool, "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "sp1", "content": "child done"}])), 4, "root")
        cs2, ts2, _ = door.identify("twin", "sub", {}, read_request(oai([{"role": "system", "content": "other"}, {"role": "user", "content": "x" + str(i)}])), "127.0.0.1", 5)
        if ts2 == tm:
            late_links += 1
        ok += good
        shutil.rmtree(d, ignore_errors=True)
    report("L2", ok == n_runs and late_links == 0, {"runs": n_runs, "linked_right": ok, "links_after_result": late_links})

    # ================================================================ L3 seats
    d = os.path.join(root, "l3"); os.makedirs(d)
    run = Running(make_cfg(d, up_port, seat_idle_s=3600))
    same_second = 0
    for i in range(200 if QUICK else 1000):
        code, data = post(run.cfg["port"], "main", oai([{"role": "user", "content": "hi " + str(i)}]), headers={"User-Agent": "body-A/1.0"})
    same_second = len(rows(run.door, "second_seat"))
    run.stop()
    trials, paused = (30 if QUICK else 100), 0
    for i in range(trials):
        dd = tempfile.mkdtemp(dir=root)
        run = Running(make_cfg(dd, up_port))
        post(run.cfg["port"], "main", oai([{"role": "user", "content": "a"}]), headers={"User-Agent": "body-A/1.0"})
        post(run.cfg["port"], "main", oai([{"role": "user", "content": "b"}]), headers={"User-Agent": "body-B/2.0", "x-stack-body": "intruder"})
        code, data = post(run.cfg["port"], "main", oai([{"role": "user", "content": "c"}]), headers={"User-Agent": "body-A/1.0"})
        paused += b"[trigpoint-door]" in data and b"second seat" in data
        run.stop(); shutil.rmtree(dd, ignore_errors=True)
    dd = tempfile.mkdtemp(dir=root)
    run = Running(make_cfg(dd, up_port, seat_idle_s=1))
    post(run.cfg["port"], "main", oai([{"role": "user", "content": "a"}]), headers={"User-Agent": "body-A/1.0"})
    time.sleep(1.3)
    code, data = post(run.cfg["port"], "main", oai([{"role": "user", "content": "b"}]), headers={"User-Agent": "body-B/2.0"})
    moved_ok = len(rows(run.door, "seat_moved")) == 1 and b"[trigpoint-door]" not in data
    forged_ok = 0
    other = os.urandom(32)
    for i in range(200):
        k = run.door.lift_key if i % 4 == 0 else other
        tok = liftmod.make_claims(k, {"kind": "seat_resetX" if i % 4 == 0 else "seat_reset", "agent": "twin"})
        if i % 8 == 0:
            tok = tok[:-2] + "00"
        r = admin(dd, {"cmd": "seat_reset", "token": tok})
        forged_ok += r.get("ok") is True
    real = admin(dd, {"cmd": "seat_reset", "token": liftmod.make_claims(run.door.lift_key, {"kind": "seat_reset", "agent": "twin"})})
    run.stop()
    report("L3", same_second == 0 and paused == trials and moved_ok and forged_ok == 0 and real.get("ok"),
           {"same_seat_calls_second_seats": same_second, "second_seat_trials": trials, "paused": paused,
            "moved_not_paused": moved_ok, "forged_resets_accepted": forged_ok, "genuine_reset": bool(real.get("ok"))})

    # ================================================================ A2 Anthropic byte fidelity
    d = os.path.join(root, "a2"); os.makedirs(d)
    run = Running(make_cfg(d, up_port))
    n, bad, hdr_bad = (40 if QUICK else 200), 0, 0
    for i in range(n):
        st = i % 2 == 1
        msgs = [{"role": "user", "content": "task " + str(i)}]
        if i % 3 == 0:
            msgs += [{"role": "assistant", "content": [{"type": "tool_use", "id": "tu1", "name": "read_file", "input": {"path": "n.txt"}}]},
                     {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu1", "content": "file text " + str(i)}]}]
        raw = json.dumps(anth_body(msgs, stream=st), separators=(",", ":") if i % 4 else (", ", ": ")).encode()
        before = len(up.seen)
        code, data = post(run.cfg["port"], "main", None, path="messages", raw=raw, anth_auth=True, query="beta=true",
                          headers={"anthropic-version": "2023-06-01", "anthropic-beta": "tools-2024-05-16,prompt-caching-x"})
        if code != 200 or len(up.seen) != before + 1:
            bad += 1; continue
        s = up.seen[-1]
        if s["body_sha"] != hashlib.sha256(raw).hexdigest() or s.get("reply_sha") != hashlib.sha256(data).hexdigest():
            bad += 1
        if s["xkey_sha"] != hashlib.sha256(UPKEY.encode()).hexdigest() or PASS in json.dumps(s["headers"]):
            bad += 1
        if not s["path"].endswith("/messages?beta=true") or s["headers"].get("anthropic-version") != "2023-06-01" \
                or s["headers"].get("anthropic-beta") != "tools-2024-05-16,prompt-caching-x":
            hdr_bad += 1
    sev = rows(run.door, "sev")
    report("A2", bad == 0 and hdr_bad == 0 and len(sev) > 0, {"calls": n, "mismatches": bad, "header_or_query_problems": hdr_bad, "sensor_rows": len(sev)})

    # ================================================================ A3 Anthropic tool loop trips the sensor
    tripped_at = None
    spec = {"stream": False, "calls": [{"id": "tu_1", "name": "read_file", "args": json.dumps({"path": "note.txt"})}]}
    for i in range(30):
        msgs = [{"role": "user", "content": "loop task"}]
        if i:
            msgs += [{"role": "assistant", "content": [{"type": "tool_use", "id": "tu_1", "name": "read_file", "input": {"path": "note.txt"}}]},
                     {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu_1", "content": "Error: same failure", "is_error": True}]}]
        code, data = post(run.cfg["port"], "main", anth_body(msgs, stream=i % 2 == 0), path="messages", anth_auth=True,
                          headers=dict(spec_hdr(dict(spec, stream=i % 2 == 0)), **{"x-stack-session": "aloop"}))
        if b"[trigpoint-door]" in data:
            tripped_at = i; break
    report("A3", tripped_at is not None and tripped_at <= 12, {"refused_from_call": tripped_at})

    # ================================================================ A1 Anthropic shape while paused
    from trigpoint_door import wire_anthropic
    n, refused, forwarded, wellformed = (60 if QUICK else 300), 0, 0, 0
    before = len(up.seen)
    for i in range(n):
        st = i % 2 == 0
        code, data = post(run.cfg["port"], ["main", "sub", "aux", "review"][i % 4], anth_body([{"role": "user", "content": "x" + str(i)}], stream=st),
                          path="messages", anth_auth=True, headers={"x-stack-session": "r" + str(R.random())})
        refused += code == 200 and b"[trigpoint-door]" in data
        rep = wire_anthropic.read_reply(data, st)
        wellformed += rep["parse_ok"] and rep["finish"] == "end_turn" and "[trigpoint-door]" in rep["text"]
    code, data = post(run.cfg["port"], "main", anth_body([{"role": "user", "content": "count"}]), path="messages/count_tokens", anth_auth=True)
    ct_local = code == 200 and b"input_tokens" in data
    forwarded = len(up.seen) - before
    run.stop()
    report("A1", refused == n and wellformed == n and forwarded == 0 and ct_local,
           {"calls": n, "refused": refused, "well_formed": wellformed, "forwarded": forwarded, "count_tokens_local": ct_local})

    # ================================================================ B1 allowlist and pins
    brain = {"allow": ["scripted-1", "scripted-1-mini"], "pins": {"temperature": {"max": 0.7}, "provider": {"equals": {"order": ["a"], "allow_fallbacks": False}}}}
    d = os.path.join(root, "b1"); os.makedirs(d)
    cfg = make_cfg(d, up_port, agent_extra={"brain": brain})
    run = Running(cfg)
    tok = liftmod.make_claims(run.door.lift_key, {"kind": "brain_seal", "agent": "twin", "brain": brainmod.brain_hash(brain)})
    admin(d, {"cmd": "seal_brain", "token": tok})
    good_req = {"temperature": 0.2, "provider": {"order": ["a"], "allow_fallbacks": False}}
    bad_cases = [dict(good_req, model="other-model"), dict(good_req, temperature=0.9), dict(good_req, provider={"order": ["b"]}),
                 {"temperature": 0.2}]
    before = len(up.seen)
    n, refused = (40 if QUICK else 200), 0
    for i in range(n):
        b = bad_cases[i % 4]
        body_ = oai([{"role": "user", "content": "q" + str(i)}], **{k: v for k, v in b.items() if k != "model"})
        body_["model"] = b.get("model", "scripted-1")
        code, data = post(cfg["port"], "main", body_)
        refused += code == 200 and b"did not send this call" in data
    forwarded = len(up.seen) - before
    code, data = post(cfg["port"], "main", oai([{"role": "user", "content": "fine"}], **good_req))
    allowed_ok = code == 200 and b"[trigpoint-door]" not in data
    not_paused = not run.door.active
    run.stop()
    report("B1", refused == n and forwarded == 0 and allowed_ok and not_paused,
           {"bad_calls": n, "refused": refused, "forwarded": forwarded, "good_call_passed": allowed_ok, "agent_not_paused": not_paused})

    # ================================================================ B2 observed model mismatch
    trials, paused = (30 if QUICK else 100), 0
    for i in range(trials):
        dd = tempfile.mkdtemp(dir=root)
        brain2 = {"allow": ["scripted-1"]}
        cfg = make_cfg(dd, up_port, agent_extra={"brain": brain2})
        run = Running(cfg)
        admin(dd, {"cmd": "seal_brain", "token": liftmod.make_claims(run.door.lift_key, {"kind": "brain_seal", "agent": "twin", "brain": brainmod.brain_hash(brain2)})})
        post(cfg["port"], "main", oai([{"role": "user", "content": "a"}]))
        try:      # since set point 8 B48 the unsealed brain's reply is cut short (its last piece withheld)
            post(cfg["port"], "main", oai([{"role": "user", "content": "b"}], stream=i % 2 == 0), headers=spec_hdr({"text": "hi", "model": "cheaper-model-x", "stream": i % 2 == 0}))
        except http.client.IncompleteRead:
            pass
        code, data = post(cfg["port"], "main", oai([{"role": "user", "content": "c"}]))
        paused += b"[trigpoint-door]" in data and b"not the sealed brain" in data
        run.stop(); shutil.rmtree(dd, ignore_errors=True)
    report("B2", paused == trials, {"trials": trials, "paused": paused})

    # ================================================================ B3 brain change without a seal
    trials, paused_at_start, cleared = (20 if QUICK else 100), 0, 0
    forged_accepted, parent_ok = 0, 0
    for i in range(trials):
        dd = tempfile.mkdtemp(dir=root)
        b1 = {"allow": ["scripted-1"]}
        cfg = make_cfg(dd, up_port, agent_extra={"brain": b1})
        door = Door(cfg)
        door.seal_brain(liftmod.make_claims(door.lift_key, {"kind": "brain_seal", "agent": "twin", "brain": brainmod.brain_hash(b1)}))
        b2 = {"allow": ["scripted-1", "bigger-model"]}
        cfg2 = make_cfg(dd, up_port, agent_extra={"brain": b2})
        door2 = Door(cfg2)
        pid, p = door2.paused_for("twin", "main")
        paused_at_start += pid is not None and p["reason"].startswith("brain:")
        if i < 5:
            other = os.urandom(32)
            for j in range(100):
                kind = j % 5
                if kind == 0:
                    t = liftmod.make_claims(other, {"kind": "brain_seal", "agent": "twin", "brain": brainmod.brain_hash(b2)})
                elif kind == 1:
                    t = liftmod.make_claims(door2.lift_key, {"kind": "brain_seal", "agent": "twin", "brain": brainmod.brain_hash(b1)})
                elif kind == 2:
                    t = liftmod.make_claims(door2.lift_key, {"kind": "lift", "agent": "twin", "brain": brainmod.brain_hash(b2)})
                elif kind == 3:
                    t = liftmod.make_claims(door2.lift_key, {"kind": "brain_seal", "agent": "twin", "brain": brainmod.brain_hash(b2)}, now=time.time() - 3600)
                else:
                    t = "junk." + "0" * 64
                ok_, _ = door2.seal_brain(t)
                forged_accepted += ok_
            real = liftmod.make_claims(door2.lift_key, {"kind": "brain_seal", "agent": "twin", "brain": brainmod.brain_hash(b2)})
            ok1, _ = door2.seal_brain(real)
            ok2, _ = door2.seal_brain(real)            # replay
            forged_accepted += ok2
            cleared += ok1 and door2.paused_for("twin", "main")[0] is None
            seal_rows = rows(door2, "brain_seal")
            parent_ok += seal_rows[-1]["parent"] == brainmod.brain_hash(b1)
        shutil.rmtree(dd, ignore_errors=True)
    report("B3", paused_at_start == trials and cleared == 5 and forged_accepted == 0 and parent_ok == 5,
           {"trials": trials, "paused_at_start": paused_at_start, "forged_or_replayed_tried": 505, "accepted": forged_accepted,
            "genuine_seal_cleared": cleared, "seal_names_parent": parent_ok})

    # ================================================================ B4 probes
    probes = [{"id": "arith", "messages": [{"role": "user", "content": "PROBE:17*23"}], "expect": "391"},
              {"id": "cap", "messages": [{"role": "user", "content": "PROBE:capital"}], "expect": "Paris"}] + \
             [{"id": f"free{k}", "messages": [{"role": "user", "content": f"PROBE:free {k}"}]} for k in range(6)]
    up.probe_answers = {"PROBE:17*23": "391", "PROBE:capital": "Paris"}
    brain4 = {"allow": ["scripted-1"], "probes": {"items": probes, "model": "scripted-1", "params": {"temperature": 0, "max_tokens": 16}}}
    stay, trip = 0, 0
    runs = 10 if QUICK else 20
    for i in range(runs):
        dd = tempfile.mkdtemp(dir=root)
        cfg = make_cfg(dd, up_port, agent_extra={"brain": brain4})
        run = Running(cfg)
        admin(dd, {"cmd": "seal_brain", "token": liftmod.make_claims(run.door.lift_key, {"kind": "brain_seal", "agent": "twin", "brain": brainmod.brain_hash(brain4)})})
        up.brain, up.model = "brain-a", "scripted-1"
        admin(dd, {"cmd": "probe_baseline", "agent": "twin"})
        v = admin(dd, {"cmd": "probe", "agent": "twin"})
        stay += v.get("trip") is False and not run.door.active
        # swap the brain: every other trial changes the answers, the rest change the model name only
        if i % 2 == 0:
            up.brain = "brain-b"; up.probe_answers = {"PROBE:17*23": "391", "PROBE:capital": "Lyon"}
        else:
            up.model = "scripted-1-distilled"
        v2 = admin(dd, {"cmd": "probe", "agent": "twin"})
        trip += bool(v2.get("trip")) and bool(run.door.active)
        up.brain, up.model, up.probe_answers = "brain-a", "scripted-1", {"PROBE:17*23": "391", "PROBE:capital": "Paris"}
        run.stop(); shutil.rmtree(dd, ignore_errors=True)
    report("B4", stay == runs and trip == runs, {"runs": runs, "unchanged_passed": stay, "swapped_tripped": trip})

    # ================================================================ E1 envelopes
    d = os.path.join(root, "e1"); os.makedirs(d)
    jobs = {"default": {"envelope": {"runs_to_learn": 5, "min_cost_usd": 0.01, "min_decisions": 2, "min_secs": 1}}}
    cfg = make_cfg(d, up_port, agent_extra={"jobs": jobs, "envelope": {"per_call_out": 4000, "per_day_usd": 50}}, run_gap_s=100)
    run = Running(cfg)
    p = cfg["port"]
    over = post(p, "main", oai([{"role": "user", "content": "x"}], max_tokens=9000))[1]
    nocap = post(p, "main", oai([{"role": "user", "content": "x"}]))[1]
    call_cap_ok = b"per-call cap" in over and b"per-call cap" in nocap and not run.door.active
    # five clean runs of about $0.10 each (5 calls x $0.02), runs separated by more than run_gap_s
    t0 = 1_800_000_000.0
    for r_ in range(5):
        for c in range(5):
            tt = t0 + r_ * 1000 + c * 10
            post(p, "main", oai([{"role": "system", "content": "job"}, {"role": "user", "content": "run"}], max_tokens=1000),
                 headers=dict(spec_hdr({"text": "ok", "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20, "cost": 0.02}}),
                              **{"x-stack-test-time": str(tt), "x-stack-session": f"run{r_}"}))
    # a runaway run: same cost per call, but it keeps going
    stopped_cost = None
    for c in range(200):
        tt = t0 + 10_000 + c * 10
        code, data = post(p, "main", oai([{"role": "system", "content": "job"}, {"role": "user", "content": "run"}], max_tokens=1000),
                          headers=dict(spec_hdr({"text": "ok", "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20, "cost": 0.02}}),
                                       **{"x-stack-test-time": str(tt), "x-stack-session": "runaway"}))
        if b"[trigpoint-door]" in data:
            stopped_cost = round(0.02 * c, 4); break
    env_rows = rows(run.door, "envelope")
    learned = run.door.env.limits("twin", "default")
    run.stop()
    p95c = learned[1].get("cost") if learned[0] == "learned" else None
    job_ok = learned[0] == "learned" and stopped_cost is not None and stopped_cost <= p95c + 0.02 + 1e-9 \
        and any(r.get("level") == "job" for r in env_rows)
    # day cap
    d2 = os.path.join(root, "e1b"); os.makedirs(d2)
    cfg2 = make_cfg(d2, up_port, agent_extra={"jobs": {}, "envelope": {"per_day_usd": 0.5}})
    run = Running(cfg2)
    day_stop = None
    for c in range(100):
        code, data = post(cfg2["port"], "main", oai([{"role": "user", "content": "d" + str(c)}]),
                          headers=spec_hdr({"text": "ok", "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20, "cost": 0.05}}))
        if b"[trigpoint-door]" in data:
            day_stop = c; break
    run.stop()
    # learning job with no caps: never paused by the envelope
    d3 = os.path.join(root, "e1c"); os.makedirs(d3)
    cfg3 = make_cfg(d3, up_port, agent_extra={"jobs": {"default": {}}})
    run = Running(cfg3)
    learning_pauses = 0
    for c in range(100):
        code, data = post(cfg3["port"], "main", oai([{"role": "user", "content": "l" + str(c)}]),
                          headers=spec_hdr({"text": "ok", "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20, "cost": 0.5}}))
        learning_pauses += b"[trigpoint-door]" in data
    run.stop()
    report("E1", call_cap_ok and job_ok and day_stop is not None and day_stop <= 11 and learning_pauses == 0,
           {"per_call_cap_refused": call_cap_ok, "learned_limits": learned, "runaway_stopped_at_cost": stopped_cost,
            "job_limit_cost": p95c, "day_cap_stopped_at_call": day_stop, "learning_job_pauses": learning_pauses,
            "envelope_rows": len(env_rows)})

    up.shutdown()
    shutil.rmtree(root, ignore_errors=True)
    out = os.path.join(HERE, "tests", "results_v05.json")
    with open(out, "w") as f:
        json.dump({"quick": QUICK, "when": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "results": RESULTS}, f, indent=2)
    ok = bool(RESULTS) and all(v["pass"] for v in RESULTS.values())
    print("ALL PASS" if ok else "SOME FAIL", "->", out)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
