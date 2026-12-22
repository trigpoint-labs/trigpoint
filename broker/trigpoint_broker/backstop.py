# SPDX-License-Identifier: Apache-2.0
"""The backstop: an exact-match check on everything the broker passes on, for the logins it holds (PREREG Amendment
6). Defence in depth only: no server is given a login (each has a stand-in; the forwarder adds the login on the way
out), so none can echo one. What is looked for, exactly: each held login whole and its first 12 characters past any
fixed public prefix (with the prefix and without it), each raw, URL-encoded (%XX for some or every character, any
hex case, or with + for a space), base64 and base64url (at each of the three byte alignments). A match is replaced
with MARK. Anything else (a login split, spaced out, re-encoded, decoded twice) isn't looked for: that is the
forwarder's job, by never giving it to a server."""
import base64
import json
import re
import threading
import urllib.parse

MARK = "[a held login was removed here]"
PREFIXES = ("github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "xoxb-", "xoxp-", "xoxa-", "xoxe-", "xapp-")
MIN_PART = 8                    # a base64 piece shorter than this isn't looked for: it would match ordinary text


class Withheld(Exception):
    """An answer not passed on at all (kept for callers; the backstop withholds only what it can't write)."""


def _b64(raw):
    out = set()
    for k, drop in ((0, 0), (1, 2), (2, 3)):
        enc = base64.b64encode(b"\0" * k + raw).decode()
        core = enc[drop:4 * ((k + len(raw)) // 3)]     # only what the login's own bytes decide
        if len(core) >= MIN_PART:
            out.update((core, core.replace("+", "-").replace("/", "_")))
    return out


def first_part(secret):
    """Its first 12 characters past any fixed public prefix, with the prefix (BL1's "first 12", Amendment 2)."""
    pre = next((p for p in PREFIXES if secret.startswith(p)), "")
    return secret[:len(pre) + 12]


def forms(secret):
    """Every form of secret looked for, longest first."""
    pre = next((p for p in PREFIXES if secret.startswith(p)), "")
    parts = {secret}
    if len(secret) > len(pre) + 12:
        parts.update((secret[:len(pre) + 12], secret[len(pre):len(pre) + 12]))
    out = set()
    for s in parts:
        q = urllib.parse.quote(s, safe="")
        every = "".join("%%%02X" % b for b in s.encode())
        out.update((s, q, q.lower(), urllib.parse.quote_plus(s), every, every.lower()))
        out.update(_b64(s.encode()))
    return sorted((f for f in out if f), key=len, reverse=True)


class Backstop:
    def __init__(self):
        self._mu = threading.Lock()
        self._secrets = {}                  # label -> secret
        self._rx = {}                    # frozenset of secrets -> compiled pattern
        self.count = 0

    def hold(self, label, secret):
        if secret:
            with self._mu:
                self._secrets[label] = secret

    def drop(self, label):
        with self._mu:
            self._secrets.pop(label, None)

    def held(self, label):
        with self._mu:
            return label in self._secrets

    def _pattern(self, also=()):
        with self._mu:
            key = frozenset(set(self._secrets.values()) | {s for s in also if s})
            rx = self._rx.get(key)
        if rx is None and key:
            fs = sorted({f for s in key for f in forms(s)}, key=len, reverse=True)
            # a %XX form in any hex case, mixed included; every other form exactly
            rx = re.compile("|".join("(?i:%s)" % re.escape(f) if "%" in f else re.escape(f) for f in fs))
            with self._mu:
                if len(self._rx) > 64:
                    self._rx.clear()
                self._rx[key] = rx
        return rx

    def scrub(self, obj, also=(), _count=True, allow=None):
        """obj with every held login's listed forms replaced in its strings, keys and integers; (obj, how many)."""
        rx = self._pattern(also)
        if rx is None:
            return obj, 0
        n = [0]

        def s(x):
            if isinstance(x, str):
                y, k = rx.subn(MARK, x)
                n[0] += k
                return y
            if isinstance(x, bool) or not isinstance(x, int):
                return x
            y = s(str(x))
            return x if y == str(x) else y
        stack = [(obj, None, None)]
        root = [None]
        # an explicit stack, so an answer nested deep is walked without recursion
        while stack:
            x, parent, key = stack.pop()
            if isinstance(x, dict):
                keys = [s(k) if isinstance(k, str) else k for k in x]
                y = dict.fromkeys(keys)                  # in order; each value is filled in as it is walked
                for k, v in zip(keys, x.values()):
                    stack.append((v, y, k))
            elif isinstance(x, list):
                y = [None] * len(x)
                for i, v in enumerate(x):
                    stack.append((v, y, i))
            else:
                y = s(x)
            if parent is None:
                root[0] = y
            else:
                parent[key] = y
        if n[0] and _count:
            with self._mu:
                self.count += n[0]
        return root[0], n[0]

    def scrub_str(self, s, also=(), allow=None):
        if not s:
            return s, 0
        return self.scrub(s, also=also, _count=False)

    def scrub_answer(self, obj, also=()):
        return self.scrub(obj, also=also)

    def leaks(self, data, also=()):
        rx = self._pattern(also)
        text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
        return bool(rx and rx.search(text))

    def dumps(self, obj, also=()):
        """The JSON the agent gets: scrubbed, written with every non-ASCII character escaped, and checked whole."""
        clean, n = self.scrub(obj, also=also)
        try:
            data = json.dumps(clean, ensure_ascii=True, separators=(",", ":")).encode()
        except (RecursionError, ValueError):
            data = None                                  # nested past what can be written: never sent in part
        if data is None or self.leaks(data, also):
            why = "the answer was withheld: it held a login, or nested too deep to write"
            data = json.dumps({"jsonrpc": "2.0", "id": obj.get("id") if isinstance(obj, dict) else None,
                               "error": {"code": -32603, "message": why}}).encode()
            n += 1
        return data, n
