# SPDX-License-Identifier: Apache-2.0
"""A GitHub App as GitHub's login: installation tokens of an hour, minted by the broker, as its user, on demand, and
renewed on the first request made within ten minutes of expiry or later; an idle broker renews none (PREREG
Amendment 6). Neither the App's private key nor any token minted from it goes to
GitHub's server, which holds a stand-in; the forwarder asks this for the token now, at each request.

The store holds the App as one line: ghapp:APP_ID:INSTALLATION_ID:BASE64_OF_THE_PEM_FILE (DEPLOY.md). The JWT that
asks for a token is signed RS256 by the openssl command (Python's standard library has no RSA), the key passed on a
pipe, never in a file or an argument."""
import base64
import calendar
import json
import os
import re
import subprocess
import threading
import time

APP = re.compile(r"ghapp:([0-9]{1,12}):([0-9]{1,15}):([A-Za-z0-9+/]+={0,2})")
RENEW_S = 600
SHAPE = "ghs_" + "0" * 36                # an installation token's shape, for the server's stand-in


def is_app(secret):
    return bool(secret and APP.fullmatch(secret))


def _b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=")


class AppLogin:
    """Called for the token now: minted when there is none or it ends within RENEW_S. fetch(method, path, headers,
    body) -> (status, body), to api.github.com through the forwarder's connection; on_new(token) when one is minted."""

    def __init__(self, secret, fetch, on_new=lambda token: None, clock=time.time):
        m = APP.fullmatch(secret)
        if not m:
            raise ValueError("not a GitHub App login (ghapp:APP_ID:INSTALLATION_ID:BASE64_PEM)")
        self.app_id, self.installation = m.group(1), m.group(2)
        self._key = base64.b64decode(m.group(3))
        self.fetch, self.on_new, self.clock = fetch, on_new, clock
        self._token, self._ends = None, 0
        self._mu = threading.Lock()

    def __call__(self):
        with self._mu:
            if self._token is None or self.clock() > self._ends - RENEW_S:
                self._mint()
            return self._token

    def _jwt(self):
        now = int(self.clock())
        head = _b64u(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
        body = _b64u(json.dumps({"iat": now - 60, "exp": now + 540, "iss": self.app_id}).encode())
        signing = head + b"." + body
        r, w = os.pipe()
        try:
            os.write(w, self._key)                       # a PEM key fits the pipe's buffer whole
            os.close(w)
            w = None
            out = subprocess.run(["openssl", "dgst", "-sha256", "-sign", "/dev/fd/%d" % r], input=signing,
                                 capture_output=True, pass_fds=(r,), timeout=20)
        finally:
            os.close(r)
            if w is not None:
                os.close(w)
        if out.returncode or not out.stdout:
            raise ValueError("the App's key didn't sign (openssl said no)")
        return (signing + b"." + _b64u(out.stdout)).decode()

    def _mint(self):
        status, raw = self.fetch("POST", "/app/installations/%s/access_tokens" % self.installation,
                                 {"Authorization": "Bearer " + self._jwt(), "Accept": "application/vnd.github+json",
                                  "Content-Length": "0"})
        try:
            got = json.loads(raw)
            token = got["token"]
            ends = calendar.timegm(time.strptime(got["expires_at"], "%Y-%m-%dT%H:%M:%SZ"))
        except (ValueError, KeyError, TypeError):
            raise ValueError("GitHub didn't mint a token (HTTP %d)" % status)
        if status != 201 or not re.fullmatch(r"ghs_[A-Za-z0-9]{20,255}", token or ""):
            raise ValueError("GitHub didn't mint a token (HTTP %d)" % status)
        self.on_new(token)
        self._token, self._ends = token, ends
