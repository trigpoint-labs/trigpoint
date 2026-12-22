# SPDX-License-Identifier: Apache-2.0
"""The broker's line to the daemon: POST /api/broker/check, /api/broker/ask and /api/broker/stopped on the agent's
port, with the broker's own token (broker.token, which only the broker's user reads), as the daemon's hook asks on its
own route with tools.token (DAEMON_SPEC D16b, D17). The broker's asks are its own: the agent's user holds a copy of
tools.token for the hook, and with it can't share, use up or close an ask the broker is waiting on.

The token never travels: each request carries a fresh nonce (its time first) and an HMAC under the token of the kind,
the nonce, the path and the body (and of the body's length, for a large one). The daemon's answer carries an HMAC of
the same nonce and the answer (X-TP-Answer-Mac), and a signature with the daemon's own answer key over the nonce, the
digest of the request it answers and the answer, under the label `broker-answer` (X-TP-Answer-Sig), checked with
answer.pub. An answer without both is not the daemon's, and the call doesn't go out."""
import hashlib
import hmac
import http.client
import json
import os
import re
import time


class DaemonDown(Exception):
    """The daemon didn't judge the call: not reachable, a fault, a refusal of the request, or an answer that isn't
    its own. The call doesn't go out."""


class AnswerLost(DaemonDown):
    """The request went out, or may have, and no answer came back (the connection broke, or timed out): the daemon may
    have judged it. A check is asked again with the same request id, which the daemon answers as it did (J6 item 17)."""


class NoSuchCall(DaemonDown):
    """The daemon holds no such call or ask (HTTP 404): stopped already, unknown, or past the time it is kept."""


class DaemonBusy(DaemonDown):
    """The daemon is reading its two large calls at once already (HTTP 503): this one may wait for a place."""


def read_token(path):
    from trigpoint_daemon.keyfile import is_key_file
    if is_key_file(path):
        raise ValueError("%s is a key file, not a token: nothing past its first characters was read" % path)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    import stat
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError("%s isn't a plain file" % path)
    with os.fdopen(fd, "rb") as f:
        raw = f.read(48)
    token = raw.decode("ascii", "replace").strip()
    if len(raw) >= 48 or not token or any(not (c.isalnum() or c in "-_") for c in token):
        raise ValueError("%s doesn't hold a token (one line of letters, digits, - and _)" % path)
    return token


def read_answer_pub(value):
    """The daemon's answer key: 64 hex digits, or a file holding them (answer.pub)."""
    v = value
    if isinstance(v, str) and os.path.isfile(v):
        from trigpoint_daemon.keyfile import is_key_file
        if is_key_file(v):
            raise ValueError("%s is a key file, not the daemon's answer key" % v)
        with open(v) as f:
            v = f.read(200).strip()
    if not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v):
        raise ValueError("the daemon's answer key is 64 hex digits (answer.pub)")
    return bytes.fromhex(v)


class DaemonLink:
    KIND = "broker"
    LABEL = b"broker-answer"

    def __init__(self, port, token, answer_pub, host="127.0.0.1", timeout=30):
        self.port = int(port)
        self.token = token
        self.answer_pub = answer_pub
        self.host = host
        self.timeout = timeout

    def _post(self, path, body):
        from trigpoint_daemon import tpcrypto as C
        data = json.dumps(body).encode()
        nonce = "%010d" % int(time.time()) + os.urandom(11).hex()
        k = self.KIND.encode()
        hdrs = {"Host": "localhost:%d" % self.port, "Content-Type": "application/json",
                "X-TP-Kind": self.KIND, "X-TP-Nonce": nonce,
                "X-TP-Mac": hmac.new(self.token.encode(), b"%s-ask\n%s\n%s\n" % (k, nonce.encode(), path.encode())
                                     + data, hashlib.sha256).hexdigest(),
                "X-TP-Len-Mac": hmac.new(self.token.encode(), b"%s-len\n%s\n%s\n%d" % (
                    k, nonce.encode(), path.encode(), len(data)), hashlib.sha256).hexdigest()}
        try:
            c = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            c.request("POST", "/api/" + path, body=data, headers=hdrs)
            r = c.getresponse()
            raw = r.read(1 << 20)
            c.close()
        except ConnectionRefusedError as e:
            raise DaemonDown("nothing answered on the daemon's port %d (%s)" % (self.port, type(e).__name__))
        except (OSError, http.client.HTTPException) as e:
            raise AnswerLost("no answer came back on the daemon's port %d (%s)" % (self.port, type(e).__name__))
        if r.status == 503:
            raise DaemonBusy("the daemon is busy with other large calls (HTTP 503)")
        if r.status == 404 and path in ("broker/stopped", "broker/confirm"):
            raise NoSuchCall("the daemon holds no such call (HTTP 404)")
        if r.status != 200:
            raise DaemonDown("the daemon didn't take the request (HTTP %d)" % r.status)
        want = hmac.new(self.token.encode(), b"answer\n%s\n" % nonce.encode() + raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, r.getheader("X-TP-Answer-Mac") or ""):
            raise DaemonDown("what answered on port %d isn't the daemon" % self.port)
        try:
            ok = C.ed25519_verify(self.answer_pub, self.LABEL + b"\n%s\n%s\n" % (
                nonce.encode(), hashlib.sha256(data).hexdigest().encode()) + raw,
                bytes.fromhex(r.getheader("X-TP-Answer-Sig") or ""))
        except Exception:
            ok = False
        if not ok:
            raise DaemonDown("what answered on port %d isn't the daemon (its answer isn't signed with the daemon's "
                             "key)" % self.port)
        try:
            out = json.loads(raw)
        except ValueError:
            raise DaemonDown("the daemon's answer isn't JSON")
        if not isinstance(out, dict):
            raise DaemonDown("the daemon's answer isn't an object")
        return out

    def check(self, server, tool, to=None, cls=None, inp=None, refuse=None, who=None, same=None, rid=None,
              map_sha256=None, count=None):
        """The daemon's verdict on one call: {"verdict": "ran"|"ask"|"refused"|"paused", "line", "ask"}. who: a digest
        of the agent's pass and session: an ask is shared only by calls with the same who. rid: the broker's id for
        this check: asked again with it, the daemon answers as it did, and a call it let run carries it as its id
        (J6 item 17); a ran verdict asked for again is confirmed first, and may come back "stopped" (with "marked":
        False when the daemon couldn't write that then: J7 item 2). count: with refuse, how many refusals this one
        report stands for (a forwarder's minute of repeats: outside review M6), added to the record's refused count
        by the daemon (it takes it only with refuse "forwarder", 1 to 1,000,000)."""
        body = {"server": server, "tool": tool}
        if rid and not refuse:
            body["rid"] = rid
        if to:
            body["to"] = list(to)
        if cls:
            body["class"] = cls
        if refuse:
            body["refuse"] = refuse
            if same:
                body["same"] = same                      # a refused call's input digest, to tell it from another
            if isinstance(count, int) and not isinstance(count, bool) and count > 1:
                body["count"] = count
        elif inp is not None:
            body["input"] = inp                          # the whole input: what an ask binds and shows is what runs
        if who and not refuse:
            body["who"] = who
        if map_sha256:
            body["map_sha256"] = map_sha256              # the pinned map the call was judged by (J19 item 1)
        out = self.check_raw(body)
        if out.get("verdict") not in ("ran", "ask", "refused", "paused", "stopped"):
            raise DaemonDown("the daemon's answer has no verdict")
        return out

    def check_raw(self, body):
        return self._post("broker/check", body)

    def ask(self, ask_id, gone=False, refuse=None, rid=None, mine=False):
        """An ask's status; gone closes it (refuse: the broker closed it because the call's server moved, pin or
        down, which the daemon's record says). rid: the call's request id: the poll that took the owner's allow, its
        answer lost, is answered "approved" again when it asks again with it, never "used" (J6 item 17). mine (with
        gone and rid): only an allow this rid took is stopped; an ask it didn't take is left as it is, for the
        identical calls still waiting on it (J20 generalist L1)."""
        body = {"id": ask_id}
        if rid:
            body["rid"] = rid
        if gone:
            body["gone"] = True
            if refuse:
                body["refuse"] = refuse
            if mine:
                body["mine"] = True
        return self._post("broker/ask", body).get("status")

    def confirm(self, ref):
        """A call the daemon let run (ref as for stopped) that the broker held past the ran path's short window, asked
        about again right before it is sent (J4 item 2): {"ok": True}, or {"ok": False, "line", "stopped"}: no, and
        stopped says whether the daemon marked it stopped (paused, or the list no longer lets it run) or couldn't then
        (its place wasn't sound: the broker tells it later, J5 item 9). NoSuchCall for an id it no longer holds,
        DaemonDown when it can't say: the call isn't sent either way."""
        out = self._post("broker/confirm", dict(ref))
        if not isinstance(out.get("ok"), bool):
            raise DaemonDown("the daemon's answer says neither yes nor no")
        return out

    def maps(self, report):
        """The broker's pinned maps, for the daemon's status (J22 BX-M1): {server: {"sha256": the pinned map's sha256
        or None, "holds": its pin matches}}, sent when the broker starts, after each pin and whenever it changes."""
        out = self._post("broker/maps", {"maps": report})
        if out.get("ok") is not True:
            raise DaemonDown("the daemon didn't take the broker's pinned maps")
        return out

    def stopped(self, ref, refuse):
        """The daemon judged a call (ran, or an ask the owner allowed) that the broker then stopped before it was sent:
        ref is {"call": id} (the id the daemon gave with its ran verdict) or {"ask": id}. The daemon marks that one
        call stopped, with one row naming it, and takes back what it counted as run (J2 item 3)."""
        body = dict(ref, refuse=refuse)
        out = self._post("broker/stopped", body)
        if out.get("ok") is not True:
            raise DaemonDown("the daemon didn't mark the call stopped (%s)" % str(out.get("line") or "no reason")[:200])
        return out
