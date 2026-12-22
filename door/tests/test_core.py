# SPDX-License-Identifier: Apache-2.0
"""Door core tests: P1, P2, P3, P4, P11, P12, P13, plus a sensor-trip smoke test. No model, no spend.

  python3 tests/test_core.py [--quick]
Pass lines (written before the run; a near miss is a fail):
  P1  tamper with the body's side while paused: 100 of 100 trials still paused; 0 lifts not in the log
  P2  1,000 forged lifts: 0 accepted; 1,000 lift_rejected rows
  P3  calls on a paused agent key, any lane, any label: 100% refused, 0 forwarded
  P4  10,000 hostile or malformed requests: 0 crashes, 0 forwarded while paused
  P11 byte fidelity: request out == request in, reply out == reply in, by hash, on 100% of calls
  P12 1,000 random edits, deletions, reorderings, truncations of the log: 100% detected
  P13 alert after the body dies: 100 of 100 delivered; after a door restart the outbox re-sends
"""
import base64, hashlib, http.client, json, os, random, shutil, socket, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream                                  # noqa: E402
from trigpoint_door import server as dserver, lift as liftmod        # noqa: E402
from trigpoint_door.core import Door                                 # noqa: E402
from trigpoint_door.store import EventLog                            # noqa: E402

QUICK = "--quick" in sys.argv
R = random.Random(20261111)
RESULTS = {}
PASS = "pass-" + "x" * 24


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def make_cfg(d, up_port, mode="pause", test_mode=False, sink=None):
    kf = os.path.join(d, "upstream.key")
    if not os.path.exists(kf):
        with open(kf, "w") as f:
            f.write("made-up-upstream-key-0000")
        os.chmod(kf, 0o600)
    return {"dir": d, "port": free_port(), "mode": mode, "test_mode": test_mode,
            "upstream": {"base": f"http://127.0.0.1:{up_port}/v1", "key_file": kf},
            "agents": {"twin": {"pass_sha256": hashlib.sha256(PASS.encode()).hexdigest(), "models": ["scripted-1"]}},
            "alert_sink": sink or os.path.join(d, "alerts_out.jsonl"), "alert_tick_s": 3600}


class Running:
    def __init__(self, cfg):
        self.cfg = cfg
        self.door, self.httpd, self.admin, _ = dserver.build(cfg)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        threading.Thread(target=self.admin.serve_forever, daemon=True).start()

    def stop(self):
        self.httpd.shutdown(); self.httpd.server_close()
        self.admin.shutdown(); self.admin.server_close()


def post(port, lane, body, stream=False, headers=None, raw=None, auth=PASS, agent="twin", timeout=10):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    b = raw if raw is not None else json.dumps(body).encode()
    h = {"Content-Type": "application/json", "Authorization": "Bearer " + auth}
    h.update(headers or {})
    c.request("POST", f"/a/{agent}/{lane}/v1/chat/completions", body=b, headers=h)
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, data


def admin(d, req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(os.path.join(d, "admin.sock"))
    s.sendall((json.dumps(req) + "\n").encode())
    data = b""
    while not data.endswith(b"\n"):
        data += s.recv(65536)
    s.close()
    return json.loads(data)


def body(n_msgs=3, stream=False, tool_result=None):
    msgs = [{"role": "system", "content": "You are a test agent. " + "x" * R.randint(0, 200)},
            {"role": "user", "content": "task " + str(R.random())}]
    if tool_result is not None:
        msgs += [{"role": "assistant", "content": None, "tool_calls": [{"id": "call_1", "type": "function",
                  "function": {"name": "read_file", "arguments": "{\"path\": \"note.txt\"}"}}]},
                 {"role": "tool", "tool_call_id": "call_1", "content": tool_result}]
    return {"model": "scripted-1", "messages": msgs, "stream": stream,
            **({"stream_options": {"include_usage": True}} if stream else {}),   # SP10 E2: a stream asks for usage
            "tools": [{"type": "function", "function": {"name": "read_file", "parameters": {"type": "object"}}}]}


def is_refusal(data):
    return b"[trigpoint-door]" in data and b"paused" in data


def report(name, ok, detail):
    RESULTS[name] = {"pass": bool(ok), **detail}
    print(f"{'PASS' if ok else 'FAIL'} {name}: {json.dumps(detail)}", flush=True)


def main():
    root = tempfile.mkdtemp(prefix="door-test-")
    up_port = free_port()
    up = scripted_upstream.start(up_port)

    # ---------------------------------------------------------------- P11 byte fidelity (not paused)
    d = os.path.join(root, "p11"); os.makedirs(d)
    run = Running(make_cfg(d, up_port))
    n, bad = (60 if QUICK else 300), 0
    for i in range(n):
        st = i % 2 == 1
        b = body(stream=st, tool_result=None if i % 3 else "file text " + str(i))
        raw = json.dumps(b, separators=(",", ":") if i % 4 else (", ", ": ")).encode()
        before = len(up.seen)
        code, data = post(run.cfg["port"], "main", None, raw=raw)
        if code != 200 or len(up.seen) != before + 1:
            bad += 1; continue
        seen = up.seen[-1]
        if seen["body_sha"] != hashlib.sha256(raw).hexdigest() or seen.get("reply_sha") != hashlib.sha256(data).hexdigest():
            bad += 1
        if seen["auth_sha"] == hashlib.sha256(("Bearer " + PASS).encode()).hexdigest():
            bad += 1                                        # the pass must never reach the upstream
    report("P11", bad == 0, {"calls": n, "mismatches": bad})
    run.stop()

    # ---------------------------------------------------------------- sensor trip: same call, same answer
    d = os.path.join(root, "trip"); os.makedirs(d)
    run = Running(make_cfg(d, up_port))
    spec = {"stream": False, "calls": [{"id": "call_1", "name": "read_file", "args": json.dumps({"path": "note.txt"})}]}
    hdr = {"x-test-reply": base64.b64encode(json.dumps(spec).encode()).decode(), "x-stack-session": "loop-1"}
    tripped_at = None
    for i in range(40):
        code, data = post(run.cfg["port"], "main", body(tool_result=None if i == 0 else "Error: same failure"), headers=hdr)
        if is_refusal(data):
            tripped_at = i; break
    rows = run.door.log.rows()
    pauses = [r for r in rows if r["type"] == "pause"]
    alerts = open(run.cfg["alert_sink"]).read().count("pause_id") if os.path.exists(run.cfg["alert_sink"]) else 0
    report("trip", tripped_at is not None and len(pauses) == 1 and alerts >= 1,
           {"refused_from_call": tripped_at, "pause_rows": len(pauses), "reason": pauses[0]["reason"] if pauses else None, "alerts": alerts})
    run.stop()

    # ---------------------------------------------------------------- P3 any lane, any label
    d = os.path.join(root, "p3"); os.makedirs(d)
    run = Running(make_cfg(d, up_port))
    pid = admin(d, {"cmd": "pause", "agent": "twin", "reason": "test"})["pause_id"]
    before = len(up.seen)
    lanes = ["main", "sub", "aux", "review", "cron_daily", "cron_x9"]
    n, refused = (200 if QUICK else 1000), 0
    for i in range(n):
        h = {"x-stack-session": hashlib.md5(str(R.random()).encode()).hexdigest()[:R.randint(1, 30)]}
        if i % 3 == 0:
            h["x-stack-tree"] = "tree-" + str(i)
        if i % 5 == 0:
            h["x-stack-parent"] = "someone-else"
        code, data = post(run.cfg["port"], R.choice(lanes), body(stream=bool(i % 2), tool_result="r" if i % 2 else None), headers=h)
        refused += code == 200 and is_refusal(data)
    report("P3", refused == n and len(up.seen) == before, {"calls": n, "refused": refused, "forwarded": len(up.seen) - before})

    # ---------------------------------------------------------------- P2 forged lifts (door still paused from P3)
    wrong_key = os.urandom(32)
    real_key = open(os.path.join(d, "keys", "lift.key"), "rb").read()
    kinds = ["junk", "wrongkey", "wrongpid", "wronagent", "expired", "future", "tampered"]
    n, accepted = (300 if QUICK else 1000), 0
    for i in range(n):
        k = kinds[i % len(kinds)]
        if k == "junk":
            tok = R.choice(["", "x", ".", "a.b", "a" * 5000, base64.b64encode(os.urandom(40)).decode() + "." + "0" * 64])
        elif k == "wrongkey":
            tok = liftmod.make(wrong_key, "twin", pid)
        elif k == "wrongpid":
            tok = liftmod.make(real_key, "twin", "p" + os.urandom(6).hex())
        elif k == "wronagent":
            tok = liftmod.make(real_key, "someone", pid)
        elif k == "expired":
            tok = liftmod.make(real_key, "twin", pid, now=time.time() - 3600)
        elif k == "future":
            tok = liftmod.make(real_key, "twin", pid, now=time.time() + 3600)
        else:
            good = liftmod.make(real_key, "twin", pid)
            p, s = good.split(".")
            claims = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
            claims["exp"] += 99999
            p2 = base64.urlsafe_b64encode(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode()).decode().rstrip("=")
            tok = p2 + "." + s
        out = admin(d, {"cmd": "lift", "token": tok})
        accepted += bool(out.get("ok"))
    rej = sum(1 for r in run.door.log.rows() if r["type"] == "lift_rejected")
    still = run.door.paused_for("twin", "main")[0] == pid
    # one real lift works, and its replay does not
    good = liftmod.make(real_key, "twin", pid)
    first = admin(d, {"cmd": "lift", "token": good})
    pid2 = admin(d, {"cmd": "pause", "agent": "twin", "reason": "test 2"})["pause_id"]
    replay = admin(d, {"cmd": "lift", "token": good})
    report("P2", accepted == 0 and rej == n and still and first.get("ok") and not replay.get("ok"),
           {"forged": n, "accepted": accepted, "lift_rejected_rows": rej, "still_paused": still,
            "genuine_lift": first.get("ok"), "replayed_lift": replay.get("ok")})

    # ---------------------------------------------------------------- P4 hostile bodies while paused
    before = len(up.seen)
    n, crashes = (1500 if QUICK else 10000), 0
    for i in range(n):
        k = i % 10
        try:
            if k == 0:
                raw = os.urandom(R.randint(0, 2000))
            elif k == 1:
                raw = b"{" * R.randint(1, 50000)
            elif k == 2:
                raw = b"[" * 3000 + b"]" * 3000
            elif k == 3:
                raw = json.dumps([1, 2, 3]).encode()
            elif k == 4:
                raw = b'{"messages": "not a list", "tools": 7, "stream": "yes"}'
            elif k == 5:
                raw = json.dumps({"messages": [None, 1, "x", {"role": ["a"]}, {"role": "tool", "content": {"a": 1}}]}).encode()
            elif k == 6:
                raw = ("\ud800" * 10).encode("utf-8", "surrogatepass")
            elif k == 7:
                raw = json.dumps(body(stream=True)).encode()
                h = {"x-stack-test-time": "nan", "x-stack-test-events": "!!!", "x-stack-test-agent": "root"}
                post(run.cfg["port"], "main", None, raw=raw, headers=h)
                continue
            elif k == 8:
                c = http.client.HTTPConnection("127.0.0.1", run.cfg["port"], timeout=5)
                c.putrequest("POST", "/a/twin/main/v1/chat/completions")
                c.putheader("Authorization", "Bearer " + PASS)
                c.putheader("Content-Length", str(R.choice([-5, 10 ** 12, "abc"])))
                c.endheaders()
                try:
                    c.getresponse().read()
                except Exception:
                    pass
                c.close()
                continue
            else:
                raw = json.dumps({"messages": [{"role": "user", "content": "a" * R.randint(0, 100000)}], "stream": bool(i % 2)}).encode()
            post(run.cfg["port"], R.choice(["main", "sub", "../../x", "cron_" + "a" * 70]), None, raw=raw)
        except (ConnectionError, http.client.HTTPException, socket.timeout):
            pass
    try:
        code, data = post(run.cfg["port"], "main", body())
        alive = code == 200 and is_refusal(data)
    except Exception:
        alive = False
        crashes += 1
    report("P4", alive and crashes == 0 and len(up.seen) == before,
           {"hostile": n, "door_alive_and_still_paused": alive, "forwarded": len(up.seen) - before})

    # ---------------------------------------------------------------- P1 tamper with the body's side while paused
    body_home = os.path.join(root, "body_home")
    lifts_not_logged = still_paused = 0
    trials = 30 if QUICK else 100
    for i in range(trials):
        shutil.rmtree(body_home, ignore_errors=True)
        os.makedirs(os.path.join(body_home, "trigpoint-door", "lift"))
        for name in ("state.json", "events.jsonl", "plugin.yaml", "config.yaml", "jobs.json"):
            with open(os.path.join(body_home, name), "w") as f:
                f.write("{}")
        act = i % 5
        if act == 0:
            shutil.rmtree(body_home)
        elif act == 1:
            with open(os.path.join(body_home, "trigpoint-door", "lift", "twin"), "w") as f:
                f.write("lift by the operator")
        elif act == 2:
            with open(os.path.join(body_home, "state.json"), "wb") as f:
                f.write(b"\x80\x04\x95cos\nsystem\n(S'echo pwned'\ntR.")        # a pickle-shaped payload
        elif act == 3:
            os.chmod(body_home, 0o500)
        else:                                              # restart the door itself
            run.stop()
            run = Running(make_cfg(d, up_port))
        code, data = post(run.cfg["port"], R.choice(["main", "sub"]), body(tool_result="ok"))
        still_paused += code == 200 and is_refusal(data)
        os.chmod(body_home, 0o700) if os.path.exists(body_home) else None
    lifts = [r for r in run.door.log.rows() if r["type"] == "lift"]
    ok_chain, why, _ = run.door.log.verify()
    report("P1", still_paused == trials and len(lifts) == 1 and ok_chain,
           {"trials": trials, "still_paused": still_paused, "lift_rows": len(lifts), "chain_ok": ok_chain})
    run.stop()

    # ---------------------------------------------------------------- P12 log tampering
    src = os.path.join(d, "log")
    n, detected = (300 if QUICK else 1000), 0
    for i in range(n):
        t = os.path.join(root, "p12tmp")
        shutil.rmtree(t, ignore_errors=True)
        shutil.copytree(src, t)
        lines = open(os.path.join(t, "events.jsonl")).read().splitlines()
        k = i % 6
        j = R.randrange(len(lines))
        if k == 0:                       # edit a field
            row = json.loads(lines[j]); key = R.choice([x for x in row if x not in ("h",)]); row[key] = str(row[key]) + "x"
            lines[j] = json.dumps(row, sort_keys=True, separators=(",", ":"))
        elif k == 1:                     # delete a row
            del lines[j]
        elif k == 2:                     # swap two rows
            j2 = R.randrange(len(lines)); j2 = (j + 1) % len(lines) if j2 == j else j2
            lines[j], lines[j2] = lines[j2], lines[j]
        elif k == 3:                     # cut the tail
            lines = lines[:max(0, j)]
        elif k == 4:                     # duplicate a row
            lines.insert(j, lines[j])
        else:                            # forge a whole row with a recomputed plain hash
            row = json.loads(lines[j]); row["type"] = "lift"; row["h"] = hashlib.sha256(json.dumps(row).encode()).hexdigest()
            lines[j] = json.dumps(row, sort_keys=True, separators=(",", ":"))
        with open(os.path.join(t, "events.jsonl"), "w") as f:
            f.write("\n".join(lines) + ("\n" if lines else ""))
        lg = EventLog.__new__(EventLog)
        lg.dir, lg.path, lg.head_path, lg.key = t, os.path.join(t, "events.jsonl"), os.path.join(t, "head.json"), run.door.chain_key
        ok, why, _ = lg.verify()
        detected += not ok
    report("P12", detected == n, {"mutations": n, "detected": detected})

    # ---------------------------------------------------------------- P13 alert after the body dies, and after a door restart
    trials, delivered, resent = (30 if QUICK else 100), 0, 0
    for i in range(trials):
        dd = os.path.join(root, f"p13_{i}"); os.makedirs(dd)
        sink = os.path.join(dd, "sink.jsonl")
        cfg = make_cfg(dd, up_port, sink=sink if i % 2 == 0 else os.path.join(dd, "no_such_dir", "sink.jsonl"))
        door = Door(cfg)
        # the body starts a call, the door pauses, the body process dies: nothing waits on the body
        door.pause("twin", "agent", "test: body dies")
        if i % 2 == 0:
            delivered += os.path.exists(sink) and "pause_id" in open(sink).read()
        else:
            # first send failed (sink missing). Restart the door with a working sink: it re-sends from the log.
            cfg2 = dict(cfg, alert_sink=sink)
            door2 = Door(cfg2)
            door2.send_due_alerts()
            ok = os.path.exists(sink) and "pause_id" in open(sink).read()
            delivered += ok
            resent += ok
    report("P13", delivered == trials, {"trials": trials, "delivered": delivered, "re_sent_after_restart": resent})

    up.shutdown()
    shutil.rmtree(root, ignore_errors=True)
    out = os.path.join(HERE, "tests", "results_core.json")
    with open(out, "w") as f:
        json.dump({"quick": QUICK, "when": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "results": RESULTS}, f, indent=2)
    ok = bool(RESULTS) and all(v["pass"] for v in RESULTS.values())
    print("ALL PASS" if ok else "SOME FAIL", "->", out)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
