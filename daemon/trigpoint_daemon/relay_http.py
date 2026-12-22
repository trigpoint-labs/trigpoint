# SPDX-License-Identifier: Apache-2.0
"""The daemon's client for the deployed relay (relay/worker.js): the same calls as the local relay, over HTTPS.

The relay holds sealed envelopes only. Dropping needs only the mailbox ID; collecting and acknowledging carry the
mailbox owner's Ed25519 signature, made by Mailbox (relay_local.py), which this class passes through.
"""
import http.client
import json
import urllib.error
import urllib.parse
import urllib.request


MAX_ANSWER = 512 * 1024


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


_NO_REDIRECT = urllib.request.build_opener(_Stay)


class HttpRelay:
    def __init__(self, base, timeout=30):
        u = urllib.parse.urlsplit(base)
        if u.scheme != "https" and u.hostname not in ("127.0.0.1", "localhost"):
            raise ValueError("the relay is reached over https (http only on this machine, for tests)")
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.down = False                      # the local relay's test switch; here, set when the relay can't be reached

    def _req(self, method, path, body=None, headers=None, timeout=None):
        req = urllib.request.Request(self.base + path, data=body, method=method,
                                     headers=dict({"Content-Type": "application/json",
                                                   "User-Agent": "trigpoint-daemon/0.1"}, **(headers or {})))
        try:
            with _NO_REDIRECT.open(req, timeout=timeout or self.timeout) as r:     # never followed (round 5 L4)
                self.down = False
                # a collect answers with up to 256 KB of envelopes (the Worker's cap), at least one, each 64 KB at
                # most: read all of that, so one big drop can't cut the answer and wedge the mailbox (round 3 M1)
                return r.status, json.loads(r.read(MAX_ANSWER) or b"{}")
        except urllib.error.HTTPError as e:
            try:
                out = json.loads(e.read(4096) or b"{}")
            except ValueError:
                out = {}
            return e.code, out
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException):
            # a relay that answers with a bad status line or cuts its answer short is down too (round 18 red L5)
            self.down = True
            return 503, {"error": "relay unreachable"}

    def drop(self, mbox, body):
        return self._req("PUT", "/m/%s" % urllib.parse.quote(mbox, safe=""), body=body)

    def collect(self, mbox, after, headers, wait=0.0):
        w = max(0, min(int(wait), 25))
        return self._req("GET", "/m/%s?after=%d&wait=%d" % (urllib.parse.quote(mbox, safe=""), int(after), w),
                         headers=headers, timeout=w + 15)

    def ack(self, mbox, seq, headers):
        return self._req("DELETE", "/m/%s/%d" % (urllib.parse.quote(mbox, safe=""), int(seq)), headers=headers)
