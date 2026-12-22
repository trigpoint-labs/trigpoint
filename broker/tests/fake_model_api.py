# SPDX-License-Identifier: Apache-2.0
"""A stand-in for the model's Messages API on the loopback, for test_claude_code.py (joint review J7 item 12; after
the generalist reviewer's stand-in): each /v1/messages request that offers the tool named next in FAKE_TOOL_CALLS gets
that call as its answer (tool_use); then a plain end_turn. Each request's body is appended to FAKE_MODEL_LOG. Standard
library only; it talks to nothing.

    python3 -I fake_model_api.py PORT"""
import http.server
import json
import os
import sys
import threading

PORT = int(sys.argv[1])
LOG = os.environ["FAKE_MODEL_LOG"]
CALLS = json.loads(os.environ.get("FAKE_TOOL_CALLS", "[]"))
mu = threading.Lock()
st = {"next": 0}


def sse(events):
    return b"".join(b"event: %s\ndata: %s\n\n" % (n.encode(), json.dumps(d).encode()) for n, d in events)


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, ctype, body):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send("application/json", b"{}")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            j = json.loads(raw)
        except ValueError:
            j = {}
        with mu:
            with open(LOG, "a") as f:
                f.write(json.dumps({"path": self.path, "body": j}) + "\n")
        if "count_tokens" in self.path:
            return self._send("application/json", b'{"input_tokens": 10}')
        offered = {t.get("name") for t in j.get("tools") or [] if isinstance(t, dict)}
        use, k = None, 0
        with mu:
            if st["next"] < len(CALLS) and CALLS[st["next"]][0] in offered:
                use = CALLS[st["next"]]
                st["next"] += 1
                k = st["next"]
        block = {"type": "tool_use", "id": "toolu_%02d" % k, "name": use[0], "input": use[1]} if use else \
            {"type": "text", "text": "done"}
        stop = "tool_use" if use else "end_turn"
        msg = {"id": "msg_%d" % k, "type": "message", "role": "assistant", "model": j.get("model", "x"),
               "content": [], "stop_reason": None, "stop_sequence": None,
               "usage": {"input_tokens": 10, "output_tokens": 1}}
        if not j.get("stream"):
            return self._send("application/json", json.dumps(dict(msg, content=[block], stop_reason=stop)).encode())
        ev = [("message_start", {"type": "message_start", "message": msg})]
        if use:
            ev += [("content_block_start", {"type": "content_block_start", "index": 0,
                                            "content_block": dict(block, input={})}),
                   ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                            "delta": {"type": "input_json_delta", "partial_json": json.dumps(use[1])}})]
        else:
            ev += [("content_block_start", {"type": "content_block_start", "index": 0,
                                            "content_block": {"type": "text", "text": ""}}),
                   ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                            "delta": {"type": "text_delta", "text": "done"}})]
        ev += [("content_block_stop", {"type": "content_block_stop", "index": 0}),
               ("message_delta", {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
                                  "usage": {"output_tokens": 5}}),
               ("message_stop", {"type": "message_stop"})]
        self._send("text/event-stream", sse(ev))


http.server.ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
