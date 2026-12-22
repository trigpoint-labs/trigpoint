# SPDX-License-Identifier: Apache-2.0
"""The daemon's behaviour behind its surfaces, apart from HTTP so it can be tested directly.

- Proposals come from the disc's growth log. Every owner decision (accept, decline, a caps change, a roles change)
  is built by the disc's writer through the keeper, shown on a surface with the content its digests name, approved
  with a passkey there, and recorded by the keeper exactly as approved.
- Pausing needs no signature. Lifting needs an approver's (DAEMON_SPEC D4).
- Approvers are registered by a roles statement an owner key approves elsewhere (D6). A passkey made on the local
  page, or on a phone after the 6-digit match, waits as pending until that statement is recorded.
- Phones get proposals and alerts as sealed envelopes through the relay, and send approvals back the same way.
- Refusals, pauses and lifts are rows of the disc's daemon log.
"""
import datetime as dt
import json
import os
import re
import threading
import time
import urllib.parse

from trigpoint_disc import check as checker
from trigpoint_disc import fmt, jcs, place
from trigpoint_disc import roles as R

from . import keeper as K
from . import limits as L
from . import net as N
from . import standby as SB
from . import tools as T
from . import tpcrypto as C
from . import webpush
from .relay_local import Mailbox, Relay


def _cf_class():
    import sys
    import unicodedata
    return re.compile("[%s]" % "".join(re.escape(chr(c)) for c in range(sys.maxunicode + 1)
                                       if unicodedata.category(chr(c)) == "Cf"))


_CF = _cf_class()                 # characters that reorder or hide text, matched in one pass (round 18 red team M1)


def _deeper(x, limit):
    """True if x nests deeper than limit, found without recursion."""
    stack = [(x, 1)]
    while stack:
        v, d = stack.pop()
        if isinstance(v, (dict, list)):
            if d > limit:
                return True
            stack.extend((c, d + 1) for c in (v.values() if isinstance(v, dict) else v))
    return False

Refused = K.Refused
PENDING_MAX = N.PENDING_MAX   # proposed lines kept for the page (round 6 review, L3)
PUSH_HOSTS = (".push.apple.com", "fcm.googleapis.com", ".push.services.mozilla.com", ".notify.windows.com")
AGENT_PROPOSALS_AN_HOUR = 20
UNPAIRED_HEARD_S = 7 * 86400     # an unpaired phone's mailbox is still read this long: what comes is refused
PUSH_GAP_S = 60                   # at most one push a minute to a phone
PHONE_TEXT_MAX = 6000             # bytes of one proposal's text sent to a phone
PHONE_SEALED_MAX = 60000          # bytes of one sealed message, under the relay's 64 KB
ASK_SHOWN = 4000                  # characters of a call's input an ask shows on the phone; the page shows it whole
PHONE_PROPOSALS_MAX = 30          # waiting proposals a phone's sync carries; the rest wait on the computer
PHONE_INPUT_MAX = 6000            # characters of an ask's input sent to the phone to check; past it, the computer
LAYOUT_DEPTH = 32                 # an input nested deeper is shown compact, never laid out (round 18 red team M1)
ASK_WHOLE = 262144                # characters of an input the page shows whole; past it, it says it can't
RID_KEPT_S = 900                 # how long the answer to a broker's check is kept under its request id (J6 item 17)
RID_MAX = 20000                  # and how many at most
# a broker's request id: 16 to 32 hex digits, all of which a call's id keeps (broker/stopped and broker/confirm take
# 32 at most), so one the daemon takes can always be stopped and confirmed (J7 item 6)
RID = r"[0-9a-f]{16,32}"
ASK_HOLDERS_MAX = 64             # broker calls told to wait on one shared ask, by request id (J22 L5)
ASK_GONE_S = 45                  # an ask nobody has looked after for this long: its caller stopped waiting
DIGEST_HOUR = 9                   # the daily push, at this hour of the owner's day unless they pick another (D18)
WEEK_S = 7 * 86400
PAUSES_A_WEEK_HEALTHY = 3         # more than this, on average, and the limits are wrong (D19)
REASONS = {"line": "Crosses a line", "rubric": "Fails the rubric", "not-reached": "Source not reached",
           "style": "Style", "other": "Other"}


def now_iso():
    return fmt.now()


class Daemon:
    def __init__(self, place_path, log_key_path, state_dir, origin="http://localhost:7781", rp_id="localhost",
                 phone_origin=None, phone_rp_id=None, phone_base=None, relay=None, clock=time.time, watch=True):
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        self.k = K.Keeper(place_path, log_key_path, marker=os.path.join(state_dir, "writing"))
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        os.chmod(state_dir, 0o700)                       # phone inbox seeds and envelope keys live here (H5)
        self.state_dir = state_dir
        self.gate = L.Gate(self.k, os.path.join(state_dir, "limits.json"), clock=clock)
        # the signed allowlist's judge (D24): the egress proxy asks it about each connection
        self.net = N.NetGate(self.k, self.gate, os.path.join(state_dir, "net.json"), clock=clock)
        self.net.ask_new = self._net_ask
        self.net.ask_state = lambda aid: (self.S.get("asks") or {}).get(aid) if isinstance(aid, str) else None
        # the lines the owner ticked are never dropped from the refused hosts kept for the page (20 Dec decision)
        self.net.pinned = lambda: list(((self.S.get("net_ticked") or {}).get("add")) or [])
        self.k.on_recorded = lambda op: self.net_caps_moved()
        self.k.ask_open = lambda aid: aid in self._asks_waiting()
        self.k.on_lift = self._lifted
        self.k.on_pause_end = self.gate.pause_ended
        self.origin, self.rp_id = origin, rp_id
        self.phone_origin = phone_origin or origin
        self.phone_rp_id = phone_rp_id or rp_id
        self.phone_base = phone_base or (origin + "/phone/")
        self.relay = relay or Relay()
        self.lock = threading.RLock()
        self._save_lock = threading.RLock()
        self._ask_lock = threading.RLock()        # asks: shared-or-new and closing, never interleaved (r15 M2)
        self._send_lock = threading.Lock()
        self._bcast = threading.Condition()
        self._bcast_want = None                          # None, "door" (only if the latch moved) or "all"
        self._bcast_pause = None
        self.listeners = []
        self.pairings, self.reg_challenges = {}, {}
        self.junk = {}                                   # device -> messages that didn't open or verify
        self._stop = False
        import glob
        for tmp in glob.glob(os.path.join(self.state_dir, "state.json.*.tmp")):
            try:
                os.remove(tmp)                           # a save cut by a stop: its own temp file (round 22 L8)
            except OSError:
                pass
        self.S = self._load()
        # no net.json, and not the first start (round 7 review, N4): the day's counts start again from nothing, and a
        # row says so; the file is made at once, so a start with none is only ever the first or one of these
        if self.net.fresh:
            if self.S.get("net_seen"):
                self.net.restarted("%s wasn't there at start, and it isn't the first start: the day's counts start "
                                   "again from nothing" % "net.json")
            self.net.save()
        if not self.S.get("net_seen"):
            self.S["net_seen"] = True
            self.save()
        self.net_caps_moved()                            # the signed hosts as the ticks last saw them (round 9, M1)
        # the broker's pinned maps, by their sha256 (J19 item 1): which tools reach paths their call doesn't name
        for server, sha in (self.S.get("pinned_maps") or {}).items():
            T.pinned_map(server, sha)
        for server, holds in (self.S.get("broker_pins") or {}).items():
            if isinstance(server, str) and isinstance(holds, bool):
                T.BROKER_PINS[server] = holds            # what the broker last said of its pins (J22 BX-M1)
        self.mailboxes = {}
        self.vapid = self._vapid_key()
        self._last_push = {}
        self._push_later = set()
        for d in self.S["devices"]:
            if d.get("active") or self._recently_unpaired(d):
                self._open_inbox(d)
        self._seen_tails = None
        self._bcast_pause = self.k.latch()["pause_row"]
        if watch:                                        # tests drive the watch's steps themselves
            threading.Thread(target=self._watch, daemon=True).start()
        threading.Thread(target=self._broadcaster, daemon=True).start()

    # ------------------------------------------------------------------ state
    def _load(self):
        p = os.path.join(self.state_dir, "state.json")
        if os.path.exists(p):
            with open(p) as f:
                return json.load(f)
        return {"devices": [], "pending": {}, "agent_name": None}

    def save(self):
        """One writer at a time, each to its own temporary file (RT-M6)."""
        with self._save_lock:
            p = os.path.join(self.state_dir, "state.json")
            # made whole first: another thread changing the state while it is walked is tried again, never half
            # written (round 19 state L2)
            for i in range(50):                          # 5 could all lose to a busy thread (round 23 L4)
                try:
                    text = json.dumps(self.S)
                    break
                except RuntimeError:
                    if i == 49:
                        raise
                    time.sleep(0.01)
            tmp = "%s.%d.%s.tmp" % (p, os.getpid(), os.urandom(4).hex())
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "w") as f:
                    f.write(text)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, p)
            except OSError:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
                raise

    def _vapid_key(self):
        """The daemon's VAPID key (RFC 8292): who sends this daemon's pushes. Made once, kept 0600."""
        p = os.path.join(self.state_dir, "vapid.key")
        if not os.path.exists(p):
            sk, _ = webpush.p256_keypair()
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(sk)
        with open(p, "rb") as f:
            sk = f.read(32)
        return sk, webpush.p256_keypair(sk)[1]

    def _watch(self):
        """Something new for the owner (a proposal the agent wrote, a pause): every phone gets a sync, and a push."""
        while not self._stop:
            try:
                self._ticks = getattr(self, "_ticks", 0) + 1
                if self._ticks % 12 == 1:
                    self._tidy_decision_files()          # expired decision files go, about once a minute
                self.gate.expire()                       # holds not settled count when they expire, not later (L13)
                self.k.refusal_counts()                  # a phone's counted refusals, as a row at the hour's end
                self.k.flush_due()                       # the calls log's rows, signed in batches (D17; r17 M1)
                was = self.k.unsound
                self.k.guard()                           # anything but the daemon changed the place? (round 5 H1)
                if self.k.unsound and not was:
                    self.notify("latch")
                    self.broadcast_state()
                    self.push_all("unsound")
                full = bool(self.k.disc_full())
                if full and not getattr(self, "_was_full", False):
                    # the agent's calls stop here: every surface says so, and the phones are told at once (r19 M1)
                    self.notify("latch")
                    self.broadcast_state()
                    self.push_all("unsound")
                self._was_full = full
                self.digest_tick()
                self.net.tick()                          # the allowlist's minutes, days and leases (D24)
                self.net_caps_moved()                    # and its ticks, after any caps change (round 9 review, M1)
                for d in list(self.S["devices"]):
                    if self._recently_unpaired(d) and not d.get("told"):
                        self._tell_unpaired(d)
            except Exception:
                pass
            try:
                tails = (self.k.tail("growth"), self.k.latch()["pause_row"], len(self.k.open))
                waiting = sum(1 for p in self.proposals() if p["status"] == "waiting")
                if self._seen_tails is not None and tails[:2] != self._seen_tails[0][:2]:
                    self.broadcast_state()
                    # a pause pushes at once, because the agent has stopped; proposals wait for the day's one push
                    # (D18)
                    if tails[1] and tails[1] != self._seen_tails[0][1]:
                        self.push_all("pause", pause_row=tails[1])
                    self.notify("record")
                self._seen_tails = (tails, waiting)
            except Exception:
                pass
            time.sleep(5)

    def push_all(self, kind="digest", pause_row=None):
        """One fixed push to every phone that subscribed: it says only that something needs the owner (pass line
        13). Sent from the daemon itself (hand-off section 3, option (a)); the relay never holds a subscription.
        kind: "pause" (sent at once; never sent for a pause already lifted, even when a gap delayed it), "ask" (a
        call marked ask every time), "unsound", or "digest" (the day's one push) (D18)."""
        if kind == "pause":
            st = self.k.latch()
            if not st["paused"] or (pause_row and st["pause_row"] != pause_row):
                return                                   # lifted already: nothing to push
        if not any(d.get("active") and d.get("push") for d in self.S["devices"]):
            return False                                 # no phone to push to: nothing sent, nothing counted (M5)
        # counted once a phone's push service takes it, not when asked for, once however many phones (reader L7)
        eid = os.urandom(6).hex()
        for d in self.S["devices"]:
            self._push_one(d["id"], kind, pause_row, eid=eid)

    def _push_one(self, dev_id, kind, pause_row=None, tries=0, eid=None):
        """One phone's push. A second event inside the minute is pushed when the minute is up, once (round 3 L7); a
        push that fails is tried again for that phone only, five times at most, never for the others (round 6 red
        team M2); a pause lifted meanwhile is not pushed."""
        if self._stop:
            return
        if kind == "pause":
            st = self.k.latch()
            if not st["paused"] or (pause_row and st["pause_row"] != pause_row):
                return
        d = next((x for x in self.S["devices"] if x["id"] == dev_id), None)
        sub = d.get("push") if d else None
        if not d or not d.get("active") or not sub:
            return
        wait = PUSH_GAP_S - (time.time() - self._last_push.get(dev_id, 0))
        if wait > 0:
            # every event inside the minute waits with the others: when the minute is up, one push goes if any of
            # them still needs the owner (a pause lifted meanwhile never swallows an ask's push) (round 7 L5)
            self.__dict__.setdefault("_push_waiting", {}).setdefault(dev_id, []).append((kind, pause_row, eid))
            if dev_id not in self._push_later:
                self._push_later.add(dev_id)
                self._later(wait + 0.5, dev_id, None, None, tries)
            return
        self._last_push[dev_id] = time.time()

        def go():
            try:
                code = webpush.send(sub, self.vapid[0], "https://trigpoint.xyz")
            except Exception:
                code = 0
            if 200 <= code < 300:
                with self._save_lock:
                    ps = self.S.setdefault("pushes", [])
                    if not any(x.get("id") == eid for x in ps[-50:]):                 # one event, many phones: once
                        ps.append({"t": self.gate.clock(), "kind": kind, "id": eid})
                        if kind == "digest":
                            # the window moves on: what this digest showed stays until the next one (r13 H1)
                            self.S["digest_prev"] = self.S.get("digest_at", 0)
                            self.S["digest_at"] = self.gate.clock()
                    self.S["pushes"] = [x for x in ps if x["t"] > self.gate.clock() - 5 * WEEK_S]
                try:
                    self.save()                          # kept when it lands, never only in memory (round 12 L4)
                except Exception:
                    pass
            if code in (404, 410):                       # the phone dropped the subscription
                d["push"] = None
                self.save()
            elif not 200 <= code < 300 and tries >= 4:
                # given up on: kept, so the surfaces say a push was tried and didn't land (round 18 stranger L3)
                with self._save_lock:
                    pf = self.S.setdefault("pushes_failed", [])
                    pf.append({"t": self.gate.clock(), "kind": kind, "code": code, "dev": dev_id})
                    self.S["pushes_failed"] = [x for x in pf if x["t"] > self.gate.clock() - WEEK_S][-50:]
                try:
                    self.save()
                except Exception:
                    pass
            elif not 200 <= code < 300 and tries < 4:     # not delivered: this phone again, after the gap, with
                # whatever else came meanwhile, so a pause lifted in between never takes an ask's push with it (L2)
                self.__dict__.setdefault("_push_waiting", {}).setdefault(dev_id, []).append((kind, pause_row, eid))
                if dev_id not in self._push_later:
                    self._push_later.add(dev_id)
                    self._later(PUSH_GAP_S, dev_id, None, None, tries + 1)
        threading.Thread(target=go, daemon=True).start()

    def _later(self, wait, dev_id, kind, pause_row, tries):
        def fire():
            try:
                fire1()
            except Exception:
                pass                                     # the daemon stopped, or its place went: nothing to push

        def fire1():
            self._push_later.discard(dev_id)
            if kind is None:
                waiting = self.__dict__.get("_push_waiting", {}).pop(dev_id, [])
                st = self.k.latch()
                asking = bool(self._asks_waiting())
                live = [(k, r, e) for k, r, e in waiting
                        if (k != "pause" or (st["paused"] and (not r or st["pause_row"] == r)))
                        and (k != "ask" or asking)]          # an ask closed in the gap pushes nothing (r12 L2)
                if live:
                    self._push_one(dev_id, live[-1][0], live[-1][1], tries, eid=live[-1][2])
                return
            self._push_one(dev_id, kind, pause_row, tries)
        t = threading.Timer(wait, fire)
        t.daemon = True
        t.start()

    @staticmethod
    def push_ok(sub):
        """A subscription the daemon will push to: https, at a known push service, with a P-256 key and a secret."""
        try:
            import re as _re
            import urllib.parse as up
            ep = sub["endpoint"]
            # one plain form only: https, a host of letters, digits, dots and dashes, no port, no user, nothing
            # escaped or backslashed, so the check and the sender read the same host (round 3 L8)
            if not isinstance(ep, str) or len(ep) >= 1000 or not _re.fullmatch(r"https://[a-z0-9.-]+/[A-Za-z0-9._~:/?=&+-]*", ep):
                return False
            host = up.urlsplit(ep).hostname or ""
            webpush._point(C.unb64u(sub["keys"]["p256dh"]))
            return len(C.unb64u(sub["keys"]["auth"])) == 16 and any(
                host.endswith(h) and len(host) > len(h) if h.startswith(".") else host == h for h in PUSH_HOSTS)
        except Exception:
            return False

    def notify(self, what):
        for q in list(self.listeners):
            try:
                q.put_nowait(what)
            except Exception:
                pass

    def disc_id(self):
        return self.k.P().disc

    def agent_name(self):
        return self.S.get("agent_name") or self.disc_id()

    # ------------------------------------------------------------------ proposals and decisions
    def proposals(self):
        out = self.k.proposals()
        carried = {r["data"].get("growth") for r in self.k.rows("lock") if r["type"] == "change"} | \
            {r["data"].get("growth") for r in self.k.rows(K.DAEMON_LOG) if r["type"] == "closed"}
        for p in out:
            if p["status"] == "accepted":
                p["put_in"] = p["id"] in carried
            sm = self.summary(p["id"])
            if sm:
                p["summary"] = sm
        return out

    def _decision_view(self, d, h, content, kind):
        return {"decision": d, "decision_hash": h, "content": content.decode("utf-8", "replace"), "kind": kind,
                "content_digest": d["after_sha256"], "expires_at": d["expires_at"]}

    def proposal_view(self, pid, classes=None):
        p = next((x for x in self.proposals() if x["id"] == pid), None)
        if p is None:
            raise Refused(404, "No such proposal.", "no-such-proposal")
        text = self.k.proposal_text(pid)
        # the daemon's own learning proposal is named by the daemon's record, never by the proposal's id (RT-L5)
        view = dict(p, text=text.decode("utf-8", "replace"), by_daemon=self.gate.learning_job(pid) is not None or
                    pid in (self.gate.s.get("proposed_tools") or {}))
        pt = (self.gate.s.get("proposed_tools") or {}).get(pid)
        if pt:
            # the destinations in full, with the digest the signed text names each by (round 9 reader L4)
            view["tools_wanted"] = [{"tool": "%s/%s" % (sv, n), "to": to,
                                     "digest": self.gate.dest_digest(to)[:16] if to else None} for sv, n, to, _c in pt]
        if p["status"] == "waiting":
            d, h, _ = self.k.propose("accept", {"id": pid})
            view.update(self._decision_view(d, h, text, "accept"))
        elif p["status"] == "accepted" and not self._carried_out(pid):
            # accepting says yes; the paper or the limits change with the change that carries it out (SPEC GROW-5),
            # shown here next with everything it changes, and signed the same way (M3, M5)
            if p["target"].startswith("paper:"):
                # a paper proposal's text need not be the new paper (SPEC GROW-5: the change's `to` is the new paper,
                # not the proposal text): the owner writes the paper as it will be, starting from the paper now
                now = self.k.P().read("papers/" + p["target"][6:])
                view["paper_now"] = None if now is None else now.decode("utf-8", "replace")
                return view
            caps, why = self._carry_plan(p, text, classes)
            if self.gate.tools_job(pid) or pid in (self.gate.s.get("proposed_tools") or {}):
                # the owner says what each new tool is before signing: a read, a write, a send or a delete (round 8
                # stranger M3); a send until they say otherwise
                stored0 = jcs.loads(self.k.P().read("lock/caps.json"))
                have = (T.readable(stored0.get("tools")) or {}).get("servers") or {}
                seen = []
                for sv, n, _to, _c in (self.gate.s.get("proposed_tools") or {}).get(pid, []):
                    if n not in (have.get(sv) or {}) and [sv, n] not in [x[:2] for x in seen]:
                        cls = (((T.readable((caps or {}).get("tools")) or {}).get("servers") or {}).get(sv) or {}).get(
                            n, {}).get("class")
                        seen.append([sv, n, cls])
                view["tools_added"] = seen
            if why:
                view["cant_carry_out"] = why
                view["can_close"] = True
                return view
            stored = jcs.loads(self.k.P().read("lock/caps.json"))
            if caps == stored:
                view["cant_carry_out"] = "These limits are in force already: there is nothing to put in."
                view["can_close"] = True
                return view
            try:
                d, h, _ = self.k.propose("caps", {"caps": caps, "growth": pid})
            except Refused as e:
                view["cant_carry_out"] = "These limits can't be put in: %s" % e.msg
                view["can_close"] = True
                return view
            view["carry_out"] = self._decision_view(d, h, jcs.dumps(caps), "caps")
            view["changes"] = caps_changes(stored, caps)
            view["can_close"] = True
        return view

    def close_unput(self, pid, surface):
        """An accepted proposal the owner closes without a change (nothing to put in, or not in a form that can be):
        a daemon row says so, and it leaves Needs you (round 4 M4). It changes nothing in the disc's papers or caps."""
        p = next((x for x in self.proposals() if x["id"] == pid), None)
        if p is None or p["status"] != "accepted" or p.get("put_in"):
            raise Refused(409, "Only an accepted proposal not yet put in can be closed.", "not-open")
        # limits that could be put in may be closed too: the owner sees the numbers only after accepting, and one who
        # then doesn't want them isn't left with them under Needs you for good (round 6 stranger L6)
        # one closed because it can't be put in isn't the owner's no: it doesn't rest (round 26 fix reviewer L6)
        try:
            cant = self._carry_plan(p, self.k.proposal_text(pid))[0] is None
        except Exception:
            cant = True
        self.k.append("closed", dict({"growth": pid, "surface": surface}, **({"cant": 1} if cant else {})))
        self.notify("record")
        return {"ok": True}

    def _carry_plan(self, p, text, classes=None):
        """(caps, None) for the limits that carry out an accepted proposal, or (None, why not). A learning proposal
        the daemon made puts in its job's run limits on the limits as they are now, so it never undoes another change
        (reader M3); any other is put in as written, and the page lists every change it makes, undoing included (D11).
        Either way the limits must be in a form the daemon reads as meant, as on the Limits page (round 4 M1)."""
        pid = p["id"]
        stored = jcs.loads(self.k.P().read("lock/caps.json"))
        tools_prop = pid in (self.gate.s.get("proposed_tools") or {})
        if tools_prop:
            caps = {}                                    # a tools proposal's text names digests; its tools are here
        else:
            try:
                caps = jcs.loads(text)
            except ValueError:
                return None, "This proposal isn't a set of limits (it isn't JSON), so it can't be put in."
            if not isinstance(caps, dict):
                return None, "This proposal isn't a set of named limits, so it can't be put in."
        if tools_prop:
            # the tools the daemon proposed, added to the tool list as it is now: never undoing another change
            # only what the proposal added, never the rest of its copy of the list: a tool the owner removed since
            # isn't put back (round 7 red team L6)
            wanted = [tuple(x) for x in (self.gate.s.get("proposed_tools") or {}).get(pid, [])]
            if isinstance(classes, dict):
                wanted = [(sv, n, to, classes.get("%s/%s" % (sv, n)) if classes.get("%s/%s" % (sv, n)) in
                           ("read", "write", "send", "delete") else "delete" if c == "delete" else "send")
                          for sv, n, to, c in wanted]            # never the agent's claim (round 10 red team L1)
            cur = T.readable(stored.get("tools"))
            if stored.get("tools") is not None and cur is None:
                return None, ("the signed tool list can't be read, so nothing can be added to it: sign a list that "
                              "can on the Limits page first")              # round 26 fix reviewer L5
            caps = dict(stored, tools=T.add_wanted(cur, wanted, from_owner=isinstance(classes, dict)))
        job = self.gate.learning_job(pid)
        if job is not None:
            entry = dict((caps.get("jobs") or {}).get(job) or {})
            jobs = dict(stored.get("jobs") or {})
            jobs[job] = dict(jobs.get(job) or {}, **{k: entry[k] for k in L.LEARNING if k in entry})
            caps = dict(stored, jobs=jobs)
        why = L.caps_problem(caps)
        if why:
            return None, "These limits can't be put in: %s." % why
        return caps, None

    def agent_propose(self, pid, target, text, summary=None):
        """A proposal from the agent: written by the daemon, the place's only writer, under the keeper's lock, then
        checkpointed and signed. Its id, target and text are the disc's to judge (SPEC GROW-1). summary: one line in
        plain English, shown first on the phone and the page, marked as the agent's own words, with the exact change
        under it (D21). It isn't signed: what is signed is the change."""
        if not isinstance(pid, str) or not isinstance(target, str) or not isinstance(text, str):
            raise Refused(400, "A proposal is an id, a target (caps, or paper:NAME) and a text.", "bad-proposal")
        if self.k.disc_full():
            # the disc's last members are the owner's: the agent proposes nothing more (round 17 red team L1)
            raise Refused(507, "The disc is nearly full: the agent's proposals stop here, so the owner's approvals and "
                          "lifts can still be recorded. Start the agent on a new disc.", "disc-full")
        if pid.startswith(("limits-", "tools-")):
            # the daemon's own proposals' ids: the agent never takes one (round 8 red team L4)
            raise Refused(400, "Ids starting limits- or tools- are the daemon's own.", "bad-proposal")
        if summary is not None:
            if not isinstance(summary, str):
                raise Refused(400, "A summary is one line of text.", "bad-proposal")
            summary = " ".join("".join(ch for ch in summary if ch.isprintable()).split())[:200] or None
        body = text.encode("utf-8")
        if len(body) > 256 * 1024:
            raise Refused(413, "A proposal is 256 KB at most.", "too-large")
        with self.k.writing(), self._save_lock:          # counted and written as one step (round 5 M1)
            now = time.time()
            recent = [t for t in self.S.setdefault("agent_proposed", []) if now - t < 3600]
            if len(recent) >= AGENT_PROPOSALS_AN_HOUR:
                raise Refused(429, "Too many proposals this hour; the owner reads each one.", "slow-down")
            self.S["agent_proposed"] = recent + [now]
            P = self.k.P()
            try:
                seq = P.propose(pid, body, target, fmt.now())
            except (place.DiscError, ValueError) as e:
                raise Refused(400, "The disc refused it: %s" % str(e)[:300], "refused") from None
            self.k.commit(P)
            if summary:
                self.S.setdefault("summaries", {})[pid] = summary
        self.save()
        self.notify("record")
        self.broadcast_state()                           # no push: proposals wait for the day's one push (D18)
        return {"ok": True, "id": pid, "seq": seq}

    def carry_paper(self, pid, content):
        """The change that carries out an accepted paper proposal, with the paper as the owner wrote it."""
        p = next((x for x in self.proposals() if x["id"] == pid), None)
        if p is None or not p["target"].startswith("paper:"):
            raise Refused(404, "No such paper proposal.", "no-such-proposal")
        if p["status"] != "accepted":
            raise Refused(409, "Accept the proposal first.", "not-accepted")
        if not isinstance(content, str) or not content.strip():
            raise Refused(400, "Write the paper as it will be.", "bad-paper")
        body = content.encode("utf-8")
        if len(body) > 256 * 1024:
            raise Refused(413, "A paper is 256 KB at most here.", "too-large")
        name = p["target"][6:]
        now = self.k.P().read("papers/" + name)
        if now == body:
            raise Refused(409, "That is the paper as it is now: nothing to change.", "no-change")
        # the text's digest is part of what names the decision: a changed text is a new decision (round 3 M3)
        d, h, _ = self.k.propose("paper", {"name": name, "content": body, "growth": pid, "sha": fmt.digest(body)},
                                 content=body)
        what = "paper %s: %s (%d lines now, %d after)" % (
            name, "written" if now is None else "replaced", 0 if now is None else now.count(b"\n"), body.count(b"\n"))
        return dict(self._decision_view(d, h, body, "paper"), changes=[{"what": what}])

    def _carried_out(self, pid):
        return self.gate._carried(pid)

    def decline_view(self, pid, reason, line):
        if reason not in REASONS:
            raise Refused(400, "Pick a reason.", "no-reason")
        line = (line or "")[:280]
        text = self.k.proposal_text(pid)
        d, h, _ = self.k.propose("decline", {"id": pid, "reason": REASONS[reason], "line": line})
        return self._decision_view(d, h, text, "decline")

    def caps_view(self, caps):
        if not isinstance(caps, dict) or not caps:
            raise Refused(400, "Limits are a set of named numbers.", "bad-caps")
        why = L.caps_problem(caps)
        if why:
            raise Refused(400, "Those limits can't be signed: %s." % why, "bad-caps")
        d, h, _ = self.k.propose("caps", {"caps": caps})
        stored = jcs.loads(self.k.P().read("lock/caps.json"))
        return dict(self._decision_view(d, h, jcs.dumps(caps), "caps"), changes=caps_changes(stored, caps))

    def approve(self, h, assertion, surface, device=None):
        """Record a decision a passkey approved: accept, decline, caps (lock or growth), or a lift."""
        K._hash_form(h)
        with self.lock:
            cred = C.unb64u(assertion.get("cred") or assertion.get("credentialId") or "") \
                if isinstance(assertion, dict) else b""
            key = self.k.approver_by_credential(cred)
            if key is None:
                pend = self._pending_key(cred)
                self.k.refuse("not-an-approver", "sha256:" + h, surface, device)
                raise Refused(403, "That passkey isn't an approver yet: the owner key has to add it first."
                              if pend else "That key isn't registered here, so it can't approve anything.",
                              "not-an-approver")
            approval = K.webauthn_approval(key, assertion)
            od = self.k.open.get(h)
            if od and od["op"] in ("lift", "keep"):
                out = self.k.lift(h, approval, surface, device)
                out["title"] = "Pause lifted" if od["op"] == "lift" else "Kept paused"
            elif od and od["op"] == "call":
                out = self.k.record_call(h, approval, surface, device)
                self._ask_decided(out["ask"], "approved")
                out["title"] = "Call allowed, once"
            else:
                out = self.k.record(h, approval, surface, device)
                out["title"] = self._title(out)
            out["recorded"] = now_iso()
            self.notify("record")
            self.broadcast_state()
            return out

    def _title(self, out):
        if out["op"] == "accept":
            return "Accepted proposal %s" % out["args"]["id"]
        if out["op"] == "decline":
            return "Declined proposal %s" % out["args"]["id"]
        if out["op"] == "caps":
            return "Limits changed"
        if out["op"] == "roles":
            return "Approvers changed"
        return "Recorded"

    # ------------------------------------------------------------------ the latch
    def pause(self, by, surface, reason="Paused by hand"):
        """A pause by hand. Its row's reason is the whole line the agent gets too ("paused by hand: ..."), and a pause
        never fails for its reason: one the disc won't hold is replaced (round 3 L4, L11, L14)."""
        with self.lock:
            reason = "".join(ch for ch in str(reason) if ch.isprintable() and not 0xD800 <= ord(ch) <= 0xDFFF)
            reason = reason.strip()[:280] or "Paused by hand"
            line = reason if reason.startswith("paused:") else "paused by hand: " + reason
            with self.k.lock:                          # no lift lands between reading the latch and holding it
                st = self.k.latch()                          # (round 16 red team L1)
                if st["paused"]:
                    # a pause by hand on top of the limits' pause: a row says a person holds it now, so the standby
                    # leaves it for a person (D22; round 9 red team M2)
                    held = False
                    if st.get("pause_row") and st.get("limit") and self.k.standby_pause(st).get("held_by_hand"):
                        held = True                          # held already: one row a pause (round 14 red team L1)
                    elif st.get("pause_row") and st.get("limit"):  # only a limits' pause is held (round 12 stranger L2)
                        try:
                            self.k.append("held", {"pause_row": st["pause_row"], "by": by, "surface": surface,
                                                   "reason": line[:400]})
                            held = True
                        except Exception:
                            pass
                    self.notify("latch")
                    return {"ok": True, "already": True, "held": held}
                try:
                    self.k.pause(by, surface, line)
                except Exception:
                    try:
                        self.k.pause(by, surface, "paused by hand: (the reason given couldn't be recorded)")
                    except Exception:
                        # the place won't take a row (it fails its checker): the pause holds here anyway, in this
                        # daemon, until it restarts; every call is refused meanwhile (round 4 H1)
                        self.k.local_pause = line
                        self.notify("latch")
                        return {"ok": True, "local": True, "why": self.k.unsound or "the disc's writer refused the row"}
                self.notify("latch")
                self.broadcast_state()                       # the alert goes with it
                return {"ok": True}

    def lift_view(self, item="lift"):
        d, h = self.k.lift_object(item)
        st = self.k.latch()
        # the pause row itself, as the disc holds it: the page checks its digest is the lift's pause_row, and shows
        # the reason and what lifting waives from it, so what it shows is bound to what is signed (round 3 L6)
        w = waives(st)
        per = str(st.get("period") or "")
        ended = bool(w and per.startswith("run:") and
                     (self.gate.s["runs"].get(per[4:]) or {}).get("end") is not None)
        if ended:
            w = None                                     # its run has ended: there's nothing left of it to waive (r11 L6)
        return {"decision": d, "decision_hash": h, "reason": st["reason"], "since": st["since"],
                "waives": w, "pause_line": st.get("line"), "run_ended": ended}

    # ------------------------------------------------------------------ approvers (D6)
    def _pending_key(self, cred):
        for p in self.S["pending"].values():
            if C.unb64u(p["credential_id"]) == cred:
                return p
        return None

    def _remember_roles(self, h, decision, add=(), remove=()):
        """Kept in the state, so an owner's approval made on another machine records after a restart."""
        ro = self.S.setdefault("roles_open", {})
        ro[h] = {"decision": decision, "add": [k.entry() for k in add], "remove": ["%s:%s" % k for k in remove]}
        for old in [x for x, v in ro.items() if v["decision"]["expires_at"] < fmt.now()]:
            ro.pop(old, None)

    def _pend(self, label, surface, key, device=None):
        """A new passkey, pending until a roles statement an owner key approves names it."""
        d, h, signers = self.k.roles_change(add=[key])
        self._remember_roles(h, d, add=[key])
        pid = C.b64u(os.urandom(6))
        self.S["pending"][pid] = {"label": label, "surface": surface, "device": device, "added": now_iso(),
                                  "credential_id": C.b64u(key.credential_id), "public": C.b64u(key.public),
                                  "rp_id": key.rp_id, "origin": key.origin, "decision_hash": h}
        self.save()
        path = os.path.join(self.state_dir, "owner-decisions", "%s.decision.json" % pid)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump(self.roles_file(h), f, indent=1, sort_keys=True)
        self.notify("approvers")
        return {"pending": pid, "decision_file": path, "decision_hash": h, "fingerprint": key.fingerprint}

    def pending_decision(self, pid):
        """The roles decision for a pending approver, made again if its place moved on."""
        p = self.S["pending"].get(pid)
        if not p:
            raise Refused(404, "No such pending approver.", "no-such-pending")
        key = self._pending_to_key(p)
        d, h, _ = self.k.roles_change(add=[key])
        p["decision_hash"] = h
        self._remember_roles(h, d, add=[key])
        self.save()
        return self.roles_file(h)

    def _pending_to_key(self, p):
        return R.Key("webauthn-es256", C.unb64u(p["public"]), credential_id=C.unb64u(p["credential_id"]),
                     rp_id=p["rp_id"], origin=p["origin"])

    def record_owner_approval(self, given):
        """An owner's approval of a roles decision, made elsewhere (trigpoint-disc approve writes it)."""
        with self.lock:
            if not isinstance(given, dict) or not isinstance(given.get("decision"), dict):
                raise Refused(400, "That is not an approval file.", "bad-form")
            if not isinstance(given.get("approval"), dict):
                d = given["decision"]
                if d.get("target") == "latch" or str(d.get("item") or "").startswith("call:"):
                    # a lift, a keep or an ask: the daemon's own decisions, which trigpoint-disc approve doesn't sign
                    raise Refused(400, "That is a decision file, not an approval: sign it first with an approver key "
                                  "where the key is, with the disc's own library (trigpoint_disc.roles "
                                  "LocalKey.approve of approval.decision_hash; trigpoint-disc approve signs the "
                                  "disc's own decisions only), written as {\"decision\": ..., \"approval\": ...}, "
                                  "then give this command that file.", "bad-form")
                raise Refused(400, "That is a decision file, not an approval: approve it with the key first "
                              "(trigpoint-disc approve), then give this command the approval it writes.", "bad-form")
            from trigpoint_disc import approval as A
            try:
                h = A.decision_hash(given["decision"]).hex()
            except Exception:
                raise Refused(400, "That is not an approval file.", "bad-form") from None
            od = self.k.open.get(h)
            if od and od["op"] in ("lift", "keep"):      # a lift approved with an approver key elsewhere
                out = self.k.lift(h, given.get("approval"), "cli")
                self.notify("latch")
                self.broadcast_state()
                return dict(out, op=od["op"])
            if od and od["op"] == "call":
                out = self.k.record_call(h, given.get("approval"), "cli")
                self._ask_decided(out["ask"], "approved")
                return dict(out, op="call")
            ro = self.S.get("roles_open", {}).get(h)
            if ro and h not in self.k.open:
                add = [R.parse_key(e) for e in ro["add"]]
                remove = [tuple(x.split(":", 1)) for x in ro["remove"]]
                self.k.adopt_roles(ro["decision"], add, remove)
            out = self.k.record(h, given.get("approval"), "cli")
            self.S.get("roles_open", {}).pop(h, None)
            self._tidy_decision_files(h)
            if out.get("op") == "roles":
                self._refresh_roles_files()
            named = {k.credential_id for k in self.k.approvers().values() if k.kind == "webauthn-es256"}
            for pid in [x for x, p in self.S["pending"].items() if C.unb64u(p["credential_id"]) in named]:
                del self.S["pending"][pid]
            self.save()
            self.notify("approvers")
            self.broadcast_state()
            return out

    def _refresh_roles_files(self):
        """After a roles row, every other roles decision still open was overtaken by it: each is made again from the
        roles now in force, and its file rewritten in place, so a second change in one trip needs only a fresh
        approval, never a hunt for the right file (round 3 stranger L4)."""
        folder = os.path.join(self.state_dir, "owner-decisions")
        ro = self.S.setdefault("roles_open", {})
        for name in os.listdir(folder) if os.path.isdir(folder) else []:
            path = os.path.join(folder, name)
            if not name.endswith(".decision.json") or K.is_key_file(path):
                continue
            try:
                with open(path) as f:
                    old = json.load(f)["h"]
                v = ro.pop(old, None)
                if v is None:
                    continue
                add = [R.parse_key(e) for e in v["add"]]
                remove = [tuple(x.split(":", 1)) for x in v["remove"]]
                approvers = self.k.approvers()
                add = [k for k in add if k.id not in approvers]
                remove = [r for r in remove if r in approvers]
                if not add and not remove:
                    os.remove(path)                      # already done
                    continue
                d, h, _ = self.k.roles_change(add=add, remove=remove)
                self._remember_roles(h, d, add=add, remove=remove)
                for p in self.S["pending"].values():
                    if p.get("decision_hash") == old:
                        p["decision_hash"] = h
                fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as f:
                    json.dump(self.roles_file(h), f, indent=1, sort_keys=True)
                os.replace(path + ".tmp", path)
            except (OSError, ValueError, KeyError, TypeError, Refused):
                pass
        self.save()

    def _tidy_decision_files(self, used=None):
        """Decision files for the owner key, or an approver key, that can no longer be used (recorded, or expired)
        go (ST-L3, round 4 stranger L4)."""
        for sub in ("owner-decisions", "approver-decisions"):
            self._tidy_folder(os.path.join(self.state_dir, sub), used)

    def _tidy_folder(self, folder, used):
        for name in os.listdir(folder) if os.path.isdir(folder) else []:
            path = os.path.join(folder, name)
            if not name.endswith(".decision.json") or K.is_key_file(path):
                continue                                 # only the daemon's own decision files (round 4 L1)
            try:
                with open(path) as f:
                    df = json.load(f)
                if df.get("h") == used or df["decision"]["expires_at"] < fmt.now():
                    os.remove(path)
            except (OSError, ValueError, KeyError, TypeError):
                pass

    def _key_label(self, k):
        """A key as the owner reads it where they decide on it: its label, and the start of its fingerprint, so two
        phones both called "iPhone" are never the same line (round 6 stranger L1)."""
        lab = self.S.get("labels", {}).get(C.b64u(k.credential_id)) if k.credential_id else None
        if k.id in self.k.roles()["owners"]:
            lab = "Owner key (also an approver)"
        elif getattr(k, "scope", None):
            lab = lab or "a standby approver (%s only)" % ", ".join(k.scope)
        lab = lab or ("a passkey on this computer" if k.origin == self.origin else ("an %s key" if k.kind[:1].lower() in "aeiou" else "a %s key") % k.kind)
        return "%s, key %s" % (lab, k.fingerprint[7:15])

    def roles_file(self, h):
        """The decision file for an approver change, naming exactly which keys it adds and removes (kind,
        fingerprint, label) and the approvers it leaves, so the owner signs knowing what (round 4 stranger L1). The
        disc's approve reads the decision and the roles facts; these fields are for the owner."""
        df = self.k.decision_file(h)
        od = self.k.open.get(h) or {}
        if od.get("statement") is not None:
            # the roles statement itself: its digest is the decision's after_sha256, so the owner's machine can check
            # what it signs, and which keys are approvers after it (`trigpoint-daemon check-decision FILE`), without
            # taking the daemon's word (round 5 stranger L2)
            df["statement"] = od["statement"]
            rr = self.k.P().roles_rows()
            if rr:
                # and the statement in force now, whose digest is the decision's before_sha256: the owner sees every
                # difference, owners and the log key included (round 6 M3)
                df["statement_before"] = R.statement(rr[-1]["data"])
        args = od.get("args") or {}
        now = self.k.approvers()
        after = {k.id: k for k in args.get("approvers", [])}
        df["change"] = {
            "adds": [{"kind": k.kind, "fingerprint": k.fingerprint, "label": self._key_label(k)}
                     for i, k in after.items() if i not in now],
            "removes": [{"kind": k.kind, "fingerprint": k.fingerprint, "label": self._key_label(k)}
                        for i, k in now.items() if i not in after],
            "approvers_after": sorted(k.fingerprint for k in after.values())}
        return df

    def removal_decision(self, h):
        """A waiting removal's decision made again for the roles now in force, its file rewritten in place."""
        ro = self.S.setdefault("roles_open", {})
        v = ro.get(h)
        if not v or not v.get("remove"):
            raise Refused(404, "No such removal waiting.", "no-such-removal")
        old = next((x for x in self.removing() if x["decision_hash"] == h), {})
        remove = [tuple(x.split(":", 1)) for x in v["remove"]]
        remove = [r for r in remove if r in self.k.approvers()]
        if not remove:
            ro.pop(h, None)
            self.save()
            raise Refused(409, "Already removed.", "already-removed")
        d, nh, _ = self.k.roles_change(remove=remove)
        ro.pop(h, None)
        self._remember_roles(nh, d, remove=remove)
        self.save()
        path = old.get("decision_file") or os.path.join(self.state_dir, "owner-decisions",
                                                         "remove-%s.decision.json" % nh[:16])
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.roles_file(nh), f, indent=1, sort_keys=True)
        os.replace(path + ".tmp", path)
        return {"decision_file": path, "expires_at": d["expires_at"], "decision_hash": nh}

    def removing(self):
        """Approver removals waiting for the owner key, each with its decision file (round 4 stranger L2)."""
        out = []
        folder = os.path.join(self.state_dir, "owner-decisions")
        for h, v in self.S.get("roles_open", {}).items():
            if not v.get("remove") or v.get("add"):
                continue
            path = next((os.path.join(folder, n) for n in (os.listdir(folder) if os.path.isdir(folder) else [])
                         if n.endswith(".decision.json") and not K.is_key_file(os.path.join(folder, n))
                         and _file_h(os.path.join(folder, n)) == h), None)
            keys = self.k.approvers()
            labels = [self._key_label(keys[tuple(x.split(":", 1))]) if tuple(x.split(":", 1)) in keys else x
                      for x in v["remove"]]
            out.append({"remove": v["remove"], "labels": labels, "decision_file": path,
                        "expires_at": v["decision"]["expires_at"], "decision_hash": h})
        return out

    def add_standby(self, entry):
        """The roles decision adding a standby approver: the key's entry, given the scope lift_once and keep_paused
        (the disc's ROLE-9), for the owner key to approve elsewhere, as any approver change (D6, D22; round 7
        stranger L1). The daemon never sees the standby's private key."""
        try:
            k = R.parse_key({x: v for x, v in (entry or {}).items() if x != "scope"}, "the standby key's entry")
        except (R.KeyProblem, AttributeError) as e:
            raise Refused(400, "That isn't a key entry: %s" % e, "bad-key") from None
        if k.kind == "webauthn-es256":
            raise Refused(400, "A standby holds a key file (es256 or ed25519), not a passkey.", "bad-key")
        if k.id in self.k.approvers() or k.id in self.k.roles()["owners"]:
            raise Refused(409, "That key is already an approver or an owner.", "already")
        key = R.Key(k.kind, k.public, custody=k.custody, scope=["lift_once", "keep_paused"])
        d, h, _ = self.k.roles_change(add=[key])
        self._remember_roles(h, d, add=[key])
        self.save()
        path = os.path.join(self.state_dir, "owner-decisions", "standby-%s.decision.json" % h[:16])
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.roles_file(h), f, indent=1, sort_keys=True)
        os.replace(path + ".tmp", path)
        self.notify("approvers")
        return {"decision_file": path, "decision_hash": h, "fingerprint": key.fingerprint}

    def withdraw_removal(self, h):
        """Take back an approver removal still waiting for the owner key: its decision is withdrawn and its file goes
        (round 6 stranger L7). Nothing in the disc changes."""
        K._hash_form(h)
        ro = self.S.get("roles_open", {}).get(h)
        if not ro or not ro.get("remove") or ro.get("add"):
            raise Refused(404, "No removal like that is waiting.", "not-open")
        self.S["roles_open"].pop(h, None)
        self.k.withdraw(h)
        self._tidy_decision_files(h)
        self.save()
        self.notify("approvers")
        return {"ok": True}

    def approvers_view(self):
        out = []
        for k in self.k.approvers().values():
            dev = next((d for d in self.S["devices"] if d.get("credential_id") and k.kind == "webauthn-es256"
                        and C.unb64u(d["credential_id"]) == k.credential_id), None)
            lab = self.S.get("labels", {}).get(C.b64u(k.credential_id)) if k.credential_id else None
            owner = k.id in self.k.roles()["owners"]
            out.append({"kind": k.kind, "fingerprint": k.fingerprint, "origin": k.origin, "owner": owner,
                        "label": self._key_label(k) if (owner or lab or not dev) else
                        "%s, key %s" % (dev["name"], k.fingerprint[7:15]), "scope": list(k.scope)
                        if getattr(k, "scope", None) else None,
                        "credential_id": C.b64u(k.credential_id) if k.credential_id else None})
        pend = [dict(id=i, label=p["label"], surface=p["surface"], added=p["added"], state=self.state_dir,
                     fingerprint=R.Key("webauthn-es256", C.unb64u(p["public"])).fingerprint,
                     decision_hash=p.get("decision_hash"),
                     decision_file=os.path.join(self.state_dir, "owner-decisions", "%s.decision.json" % i))
                for i, p in self.S["pending"].items()]
        return {"approvers": out, "pending": pend, "removing": self.removing(), "state": self.state_dir}

    def remove_approver(self, fingerprint):
        """The roles decision removing one approver, for the owner key to approve elsewhere (D6)."""
        k = next((k for k in self.k.approvers().values() if k.fingerprint == fingerprint), None)
        if k is None:
            raise Refused(404, "No such approver.", "no-such-approver")
        d, h, _ = self.k.roles_change(remove=[k.id])
        self._remember_roles(h, d, remove=[k.id])
        self.save()
        self.notify("approvers")                          # the waiting removal shows at once (round 5 stranger L3)
        path = os.path.join(self.state_dir, "owner-decisions", "remove-%s.decision.json" % fingerprint[7:23])
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump(self.roles_file(h), f, indent=1, sort_keys=True)
        return {"ok": True, "decision_file": path, "decision_hash": h}

    def local_credentials(self):
        return [C.b64u(k.credential_id) for k in self.k.approvers().values()
                if k.kind == "webauthn-es256" and k.origin == self.origin]

    def mac_register_start(self):
        ch = os.urandom(32)
        cid = C.b64u(os.urandom(8))
        self.reg_challenges[cid] = (ch, time.time())
        return {"challenge": C.b64u(ch), "ceremony": cid, "rp": {"id": self.rp_id, "name": "Trigpoint daemon"},
                "user": {"id": C.b64u(C.sha256(self.disc_id().encode())[:16]), "name": "owner of %s" % self.disc_id(),
                         "displayName": "Owner of %s" % self.agent_name()}}

    def mac_register_finish(self, ceremony, attestation, client_data, label):
        ch = self.reg_challenges.pop(ceremony, None)
        if not ch or time.time() - ch[1] > 600:
            raise Refused(400, "That setup has expired. Start again.", "expired")
        try:
            cred = C.webauthn_register(attestation, client_data, ch[0], self.origin, self.rp_id)
        except (C.WebAuthnError, KeyError, ValueError) as e:
            raise Refused(400, "Couldn't set up signing: %s." % e, "bad-registration") from None
        key = R.Key("webauthn-es256", C.unb64u(cred["pub"]), credential_id=C.unb64u(cred["id"]), rp_id=self.rp_id,
                    origin=self.origin)
        label = (str(label or "").strip() or "This computer")[:40]
        self.S.setdefault("labels", {})[cred["id"]] = label
        return self._pend(label, "local page", key)

    # ------------------------------------------------------------------ phones
    def pair_start(self):
        inbox = Mailbox(self.relay)
        xsk, xpk = C.x25519_keypair()
        pid = C.b64u(os.urandom(6))
        nd = os.urandom(16)
        commit = C.sha256(b"trigpoint-commit" + xpk + nd)
        self.pairings[pid] = {"inbox": inbox, "xsk": xsk, "xpk": xpk, "nd": nd, "commit": commit, "state": "waiting",
                              "started": time.time()}
        # the QR commits to the daemon's random value; it is revealed only after the phone's hello (H4)
        frag = urllib.parse.urlencode({"m": inbox.id, "k": C.b64u(xpk), "c": C.b64u(commit),
                                       "n": self.agent_name()[:64]})
        threading.Thread(target=self._pair_wait, args=(pid,), daemon=True).start()
        local = urllib.parse.urlsplit(self.phone_base).hostname in ("localhost", "127.0.0.1")
        return {"pairing": pid, "url": self.phone_base + "pair#" + frag, "mailbox": inbox.id, "local_only": local}

    def _pair_wait(self, pid):
        pr = self.pairings[pid]
        while pr["state"] == "waiting" and time.time() - pr["started"] < 600 and not self._stop:
            try:
                code, items = pr["inbox"].collect(wait=5)
            except Exception:
                code, items = 0, []
            for it in items:
                try:
                    outer = json.loads(C.open_envelope(pr["xsk"], it["env"]))
                    msg = json.loads(outer["m"])
                    if not isinstance(msg, dict) or msg.get("type") != "pair.hello":
                        continue
                    ped = C.unb64u(msg["ed25519"])
                    if not C.ed25519_verify(ped, b"trigpoint-phone-v1\n" + outer["m"].encode(), C.unb64u(outer["sig"])):
                        continue                         # not signed by the key it names: not a hello
                    ppk, np_ = C.unb64u(msg["x25519"]), C.unb64u(msg["np"])
                    if len(ppk) != 32 or len(np_) != 16 or len(ped) != 32:
                        continue
                    chal = C.sha256(b"trigpoint-pair" + pr["xpk"] + ppk + np_ + pr["commit"])
                    cred = C.webauthn_register(msg["attestationObject"], msg["clientDataJSON"], chal,
                                               self.phone_origin, self.phone_rp_id)
                    pr.update(state="code", phone_x=ppk, phone_ed=ped, phone_mailbox=str(msg["mailbox"])[:64],
                              cred=cred, device_name=str(msg.get("name", "Phone"))[:40],
                              code=self.six_digits(pr["xpk"], ppk, pr["nd"], np_), push=msg.get("push"))
                    # only now, the phone's key and value fixed, the daemon's value is revealed
                    self._send(ppk, pr["phone_mailbox"], {"type": "pair.reveal", "nd": C.b64u(pr["nd"])}, pr["inbox"])
                    self.notify("pairing")
                    break
                except Exception as e:
                    # anyone who saw the QR can drop into its mailbox: what doesn't open, or isn't a hello that
                    # holds, is skipped, and the pairing goes on waiting for the phone (RT-L6)
                    self.junk["pairing:" + pid] = self.junk.get("pairing:" + pid, 0) + 1
                    pr["why"] = "something that wasn't a phone's hello came in (%s)" % type(e).__name__
            if code != 200:
                time.sleep(2)

    @staticmethod
    def six_digits(daemon_x, phone_x, nd, np_):
        h = C.sha256(b"trigpoint-code" + daemon_x + phone_x + nd + np_)
        return "%06d" % (int.from_bytes(h[:8], "big") % 1000000)

    def pair_status(self, pid):
        pr = self.pairings.get(pid)
        if not pr:
            raise Refused(404, "No such pairing.", "no-such-pairing")
        return {"state": pr["state"], "code": pr.get("code"), "device": pr.get("device_name"), "why": pr.get("why")}

    def pair_confirm(self, pid, match):
        pr = self.pairings.get(pid)
        if not pr or pr["state"] != "code":
            raise Refused(409, "Nothing to confirm.", "nothing-to-confirm")
        if not match:
            pr["state"] = "failed"
            pr["why"] = "The codes didn't match"
            self.k.refuse("pair-code-mismatch", None, "local page")
            self._send(pr["phone_x"], pr["phone_mailbox"], {"type": "pair.failed"}, pr["inbox"])
            return {"ok": True}
        dev_id = C.b64u(os.urandom(6))
        cred = pr["cred"]
        d = {"id": dev_id, "name": pr["device_name"], "paired": now_iso(), "last_seen": now_iso(), "active": True,
             "phone_x": C.b64u(pr["phone_x"]), "phone_mailbox": pr["phone_mailbox"],
             "push": pr.get("push") if self.push_ok(pr.get("push") or {}) else None,
             "inbox_seed": C.b64u(pr["inbox"].sk), "inbox_after": pr["inbox"].after,
             "daemon_xsk": C.b64u(pr["xsk"]), "credential_id": cred["id"], "phone_ed": C.b64u(pr["phone_ed"])}
        self.S["devices"].append(d)
        pr["state"] = "paired"
        key = R.Key("webauthn-es256", C.unb64u(cred["pub"]), credential_id=C.unb64u(cred["id"]),
                    rp_id=self.phone_rp_id, origin=self.phone_origin)
        self.S.setdefault("labels", {})[cred["id"]] = pr["device_name"]
        pend = self._pend(pr["device_name"], "phone", key, device=dev_id)
        self.save()
        self._open_inbox(d)
        self._send_device(d, {"type": "pair.done", "agent": self.agent_name(), "approver": "pending",
                              "vapid": C.b64u(self.vapid[1])})
        self.sync_device(d)
        self.notify("devices")
        return {"ok": True, "device": dev_id, **pend}

    def unpair(self, dev_id):
        """Stop sending to the phone at once; removing its passkey from the approvers is a roles statement the
        owner key approves (the decision file is written for it)."""
        d = next((x for x in self.S["devices"] if x["id"] == dev_id and x.get("active")), None)
        if not d:
            raise Refused(404, "No such phone.", "no-such-phone")
        mine = [k for k in self.k.approvers().values() if k.kind == "webauthn-es256" and
                k.credential_id == C.unb64u(d.get("credential_id") or "")]
        if mine and len(self.k.approvers()) <= len(mine):
            # checked before anything changes, so it never half-happens (round 5 M4)
            raise Refused(409, "This phone holds the disc's only approver key. Add another approver (a passkey on "
                               "this computer, or another phone) before you unpair it.", "last-approver")
        d["active"] = False
        d["unpaired_at"] = time.time()
        d["told"] = False
        self._tell_unpaired(d)                           # the phone says so, not "paired"; retried until it lands
        out = {"ok": True}
        for k in self.k.approvers().values():
            if k.kind == "webauthn-es256" and k.credential_id == C.unb64u(d.get("credential_id") or ""):
                dd, h, _ = self.k.roles_change(remove=[k.id])
                self._remember_roles(h, dd, remove=[k.id])
                path = os.path.join(self.state_dir, "owner-decisions", "unpair-%s.decision.json" % dev_id)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as f:
                    json.dump(self.roles_file(h), f, indent=1, sort_keys=True)
                out["decision_file"] = path
        for pid in [x for x, p in self.S["pending"].items() if p.get("device") == dev_id]:
            self._withdraw_pending(pid)
            out["withdrawn"] = True
        self.save()
        self.notify("devices")
        self.notify("approvers")
        return out

    @staticmethod
    def _recently_unpaired(d):
        return not d.get("active") and time.time() - d.get("unpaired_at", 0) < UNPAIRED_HEARD_S

    def _tell_unpaired(self, d):
        try:
            d["told"] = self._send_device(d, {"type": "pair.unpaired"}) == 200
        except Exception:
            d["told"] = False

    def _withdraw_pending(self, pid):
        """A pending passkey taken back: every roles decision that would add it is withdrawn, from the daemon and from
        its state, and its decision file goes, so an owner's approval of it can't make it an approver (ST-M2, L6)."""
        p = self.S["pending"].pop(pid)
        cred = C.unb64u(p["credential_id"])
        ro = self.S.setdefault("roles_open", {})
        for h, v in list(ro.items()):
            try:
                adds = [R.parse_key(e) for e in v["add"]]
            except Exception:
                adds = []
            if any(k.credential_id == cred for k in adds):
                ro.pop(h, None)
                self.k.withdraw(h)
        self.k.withdraw(p.get("decision_hash") or "")
        try:
            os.remove(os.path.join(self.state_dir, "owner-decisions", "%s.decision.json" % pid))
        except OSError:
            pass

    def _open_inbox(self, d):
        mb = Mailbox(self.relay, C.unb64u(d["inbox_seed"]))
        mb.after = d.get("inbox_after", 0)
        self.mailboxes[d["id"]] = mb
        threading.Thread(target=self._inbox_loop, args=(d["id"], mb), daemon=True).start()

    def _send(self, phone_x, mailbox, msg, mb):
        """Seal to the phone, signed with the key of the daemon's mailbox the QR named (mb): the phone takes nothing
        it can't check came from this daemon."""
        with self._send_lock:
            # every message the daemon sends carries a time and a number that only grows, numbered and dropped in
            # one step so they reach the relay in that order: the phone takes no old message twice, and none out of
            # order (RT-M4)
            with self._save_lock:
                seq = max(int(self.S.get("out_seq", 0)) + 1, int(time.time() * 1000))
                self.S["out_seq"] = seq
            m = json.dumps(dict(msg, ts=int(time.time()), seq=seq))
            outer = {"m": m, "pub": C.b64u(mb.pk),
                     "sig": C.b64u(C.ed25519_sign(mb.sk, b"trigpoint-daemon-v1\n" + m.encode()))}
            env = C.seal(phone_x, json.dumps(outer).encode())
            code, _ = self.relay.drop(mailbox, json.dumps(env).encode())
            return code

    def _send_device(self, d, msg):
        mb = self.mailboxes.get(d["id"]) or Mailbox(self.relay, C.unb64u(d["inbox_seed"]))
        return self._send(C.unb64u(d["phone_x"]), d["phone_mailbox"], msg, mb)

    def needs_you(self, max_proposals=None):
        """max_proposals: the oldest this many waiting proposals get a decision built (a phone's sync), so a pile of
        proposals never slows a sync or crowds out a pause (round 12 red team M2)."""
        items = []
        built = 0
        for p in self.proposals():
            if p["status"] == "waiting":
                if max_proposals is not None and built >= max_proposals:
                    continue
                built += 1
                try:
                    v = self.proposal_view(p["id"])
                except Refused:
                    continue
                text = v["content"]
                big = len(text.encode()) > PHONE_TEXT_MAX
                # a sealed drop is 64 KB at most: a long text goes to the phone as a note to read it on the
                # computer, never cut (a cut text could not be approved anyway) (M7)
                items.append({"kind": "proposal", "id": p["id"], "target": p["target"],
                              "text": None if big else text, "too_long": big, "summary": self.summary(p["id"]),
                              "decision": v["decision"], "decision_hash": v["decision_hash"]})
        for aid, a in sorted(self._asks_waiting().items()):
            d, h = self.k.call_object(aid, a["target"])
            # which route asked: the broker (its own pass, with broker.token) or the hook (tools.token): two asks for
            # the same call can come one from each, and are answered apart (J12 generalist L3)
            items.append({"kind": "ask", "id": aid, "target": a["target"], "summary": a["line"],
                          "via": {"broker": "broker", "egress": "egress"}.get(a.get("caller"), "hook"),
                          "preview": a.get("preview"), "dests": a.get("dests") or [], "salt": a.get("salt", ""),
                          # the input in its digest's form, when short enough for the phone to check (round 12 L1)
                          "input": a.get("input") if a.get("input") and len(a["input"]) <= PHONE_INPUT_MAX else None,
                          "decision": d,
                          "decision_hash": h})
        st = self.k.latch()
        if st["paused"] and st.get("pause_row") is None:
            # a pause the place couldn't record holds in this daemon only: shown, with nothing to sign, so Today,
            # status and the phone still work and say so (round 13 red team M1)
            items.append({"kind": "alert", "id": "latch", "title": st["reason"], "since": st.get("since"),
                          "local": True, "decision": None, "decision_hash": None, "waives": None,
                          "pause_line": None, "keep": None})
            return items
        if st["paused"]:
            try:
                lv = self.lift_view()
                kv = self.lift_view("keep")
            except Refused:
                return items                             # lifted in between: nothing to sign now (round 15 M3)
            items.append({"kind": "alert", "id": "latch", "title": lv["reason"], "since": lv["since"],
                          "decision": lv["decision"], "decision_hash": lv["decision_hash"], "waives": lv["waives"],
                          "run_ended": lv["run_ended"],
                          "pause_line": lv["pause_line"], "keep": {"decision": kv["decision"],
                                                                  "decision_hash": kv["decision_hash"]}})
        return items

    def status_line(self):
        t = self.today()
        return {"agent": self.agent_name(), "paused": t["paused"]["paused"], "spend": t["spend"], "cap": t["cap"],
                "unsigned": t["unsigned"], "unsound": t["unsound"], "asks": t["asks"], "approvers": t["approvers"],
                "digest": t["digest"], "disc_full": t["disc_full"],      # the phone says it too (round 19 M1)
                "pushes_failed_week": (t.get("asks") or {}).get("pushes_failed_week", 0)}   # round 19 surfaces L5

    # ------------------------------------------------------------------ summaries, asks, the digest (D18 to D21)
    def summary(self, pid):
        """The one line shown first for a proposal: the agent's own (marked as such), or the daemon's for its own."""
        own = (self.gate.s.get("summaries") or {}).get(pid)
        if own:
            return {"by": "daemon", "text": own}
        job = self.gate.learning_job(pid)
        if job is not None:
            return {"by": "daemon", "text": "Limits for the %s job, learned from its runs" % job}
        a = (self.S.get("summaries") or {}).get(pid)
        return {"by": "agent", "text": a} if a else None

    def _rows_since(self, log, t0):
        out = []
        for r in self.k.rows(log):
            ts = fmt.time_seconds(r.get("time")) if isinstance(r.get("time"), str) else None
            if ts is not None and ts >= t0:
                out.append(r)
        return out

    def ask_counts(self):
        """Approvals the agent asked of its owner this week, how many were pauses, and the pauses' average over the
        last four weeks (D19): more than 3 a week on a healthy agent says the limits are wrong."""
        now = self.gate.clock()
        week = now - WEEK_S
        props = [r for r in self._rows_since("growth", week) if r.get("type") == "propose"]
        pause_rows = [r for r in self._rows_since(K.DAEMON_LOG, now - 4 * WEEK_S) if r.get("type") == "pause" and
                      isinstance(r.get("data"), dict) and r["data"].get("by") == "the limits"]
        this_week = [r for r in pause_rows if fmt.time_seconds(r["time"]) >= week]
        calls = [a for a in (self.S.get("asks") or {}).values() if a.get("at", 0) >= week]
        # over the weeks this daemon has kept the record, at most four: its first row, its first run, or when its
        # state was made, whichever is earliest (round 12 reader M3)
        first_row = self._rows_since(K.DAEMON_LOG, 0)[:1]
        first = min([x["start"] for x in self.gate.s["runs"].values()] +
                    [fmt.time_seconds(r["time"]) for r in first_row if r.get("time")] +
                    [self.S.setdefault("started", now)])
        weeks = max(1.0, min(4.0, (now - first) / WEEK_S))
        avg = round(len(pause_rows) / weeks, 1)
        out = {"week": len(props) + len(this_week) + len(calls), "pauses": len(this_week), "proposals": len(props),
               "calls": len(calls), "pauses_avg": avg, "limits_wrong": avg > PAUSES_A_WEEK_HEALTHY,
               # how long the average is over: four weeks, or the days since the first run (round 10 stranger L3)
               "avg_over": "the last four weeks" if weeks >= 4.0 else "the %d day%s since the record began, counted as "
               "a week" % (max(1, int((now - first) // 86400)), "" if int((now - first) // 86400) <= 1 else "s")
               if weeks <= 1.0 else "the %.1f weeks since the record began" % weeks,
               "pushes_week": sum(1 for x in self.S.get("pushes", []) if x["t"] >= week),
               "pushes_failed_week": sum(1 for x in self.S.get("pushes_failed", []) if x["t"] >= week)}
        if out["limits_wrong"]:
            out["suggest"] = {j: self.gate.learned(j) for j in sorted({x["job"] for x in self.gate.s["runs"].values()})
                              if self.gate.learned(j)}
        return out

    def digest_settings(self):
        d = dict({"hour": DIGEST_HOUR, "tz": None}, **(self.S.get("digest") or {}))
        return d

    def set_digest(self, hour, tz):
        if not isinstance(hour, int) or isinstance(hour, bool) or not 0 <= hour <= 23:
            raise Refused(400, "The digest's hour is a whole number from 0 to 23.", "bad-digest")
        if tz is not None:
            try:
                SB._zone(str(tz))
            except Exception:
                raise Refused(400, "That isn't a time zone this machine knows.", "bad-digest") from None
        self.S["digest"] = {"hour": hour, "tz": tz}
        self.save()
        return self.digest_settings()

    def _local(self, now):
        tz = self.digest_settings()["tz"]
        try:
            z = SB._zone(tz) if tz else None
        except Exception:
            z = None
        return dt.datetime.fromtimestamp(now, z) if z else dt.datetime.fromtimestamp(now).astimezone()

    def digest_view(self, new_only=False):
        """What the day's one push is about, newest first: what the standby did since the last digest (first, with an
        undo where one is possible), runs skipped while paused, what waits under Needs you, logins about to expire
        (a slot for the broker; empty until it exists). What a digest showed stays on the surfaces until the next
        digest is sent, so the owner who taps it sees it (round 13 reader H1); new_only: only what came since the
        last digest, which is what decides whether the next one goes."""
        since = self.S.get("digest_at", 0) if new_only else self.S.get("digest_prev", 0)
        standby = []
        rows = self._rows_since(K.DAEMON_LOG, since)
        pauses = {dg: r for dg, r in self.k._daemon_rows() if r.get("type") == "pause"}
        for i, r in enumerate(rows):
            if r.get("type") in ("lift", "kept") and isinstance(r.get("data"), dict) and r["data"].get("standby"):
                later = any(x.get("type") in ("pause", "lift") for x in rows[i + 1:])
                obj = r["data"].get("lift") or r["data"].get("keep") or {}
                pr = pauses.get(obj.get("pause_row") if isinstance(obj, dict) else None) or {}
                pr_id = obj.get("pause_row") if isinstance(obj, dict) else None
                lifted_since = r["type"] == "kept" and any(
                    x.get("type") == "lift" and isinstance((x.get("data") or {}).get("lift"), dict) and
                    x["data"]["lift"].get("pause_row") == pr_id for x in rows[i + 1:])
                per = str((pr.get("data") or {}).get("period") or "")
                standby.append({"what": "lifted once" if r["type"] == "lift" else "kept paused",
                                # its lift waives the burst for the rest of its period (Amendment 11)
                                "after": ("The agent carries on to the end of its %s; the next %s's burst pauses "
                                          "again." % (("run", "run") if per.startswith("run:") else ("day (UTC)", "day")))
                                if r["type"] == "lift" else None,
                                "lifted_since": lifted_since,           # settled since: no longer waiting (stranger L9)
                                "why": r["data"]["standby"], "time": r["time"],
                                "pause": str((pr.get("data") or {}).get("reason", ""))[:300],   # what it lifted (L4)
                                "undo": "pause" if r["type"] == "lift" and not later else None})
        standby.reverse()                                # newest first (round 7 stranger L6)
        skipped = [{"job": r["data"].get("job"), "time": r["time"]} for r in self._rows_since(K.DAEMON_LOG, since)
                   if r.get("type") == "skipped" and isinstance(r.get("data"), dict)]
        waiting = [p["id"] for p in self.proposals() if p["status"] == "waiting" and
                   (not new_only or (fmt.time_seconds(p.get("proposed_at")) or 0) >= since)]   # r14 L3
        tpi = self.to_put_in()
        if new_only:
            dec = {p["id"]: fmt.time_seconds(p.get("decided_at")) or 0 for p in self.proposals()}
            tpi = [x for x in tpi if dec.get(x, 0) >= since]
        return {"standby": standby, "skipped": skipped, "waiting": waiting, "to_put_in": tpi,
                "logins": [], "since": since,
                # hosts the agent tried that aren't on its allowlist: seen here and on the page, never a push (D24)
                "net_tried": len(self.net.tried()["hosts"])}

    def digest_tick(self):
        """Once a day, at the owner's hour: one push, if anything waits or happened (D18)."""
        now = self.gate.clock()
        loc = self._local(now)
        h = self.digest_settings()["hour"]
        # the digest's day is the date of the owner's hour it belongs to: 00:30 after a 23:00 hour is the day before,
        # so a late hour is kept and never slides to midnight (round 11 reader M1)
        anchor = loc - dt.timedelta(hours=(loc.hour - h) % 24)
        day = anchor.strftime("%Y-%m-%d")
        if (loc.hour - h) % 24 >= 3 or self.S.get("digest_day") == day:
            # at the owner's hour, or within three hours of it (the computer asleep then): never late in the
            # evening after a late start (round 7 reader L14); a day missed is told at the next day's hour
            return False
        try:
            with self.gate.lock:
                self.gate._roll_free()                   # a past no-run day's refusal count reaches the record (r14 L5)
                self.gate._save()
        except Exception:
            pass
        if self.gate.open_run() is None:
            try:                                         # calls refused with no run open: one proposal a day (L1)
                with self.gate.lock:                     # under the gate's lock, as a run's end is (round 16 L2)
                    self.gate._maybe_propose_tools()
            except Exception:
                pass
        v = self.digest_view(new_only=True)
        self.S["digest_day"] = day
        if v["standby"] or v["skipped"] or v["waiting"] or v["to_put_in"] or v["logins"]:
            self.push_all("digest")                      # what it showed leaves Today once a phone took it (L2)
        if not any(d.get("active") and d.get("push") for d in self.S["devices"]):
            # no phone takes pushes: the day's digest is what Today shows, and the window moves on with it, so the
            # surfaces never list everything since the record began (round 15 reader L7)
            self.S["digest_prev"] = self.S.get("digest_at", 0)
            self.S["digest_at"] = now
        self.save()
        return True

    # ------------------------------------------------------------------ the allowlist (D24)
    def _net_ask(self, hp, line):
        """An ask for one connection to a host the list marks "ask every time": the owner allows it once on the page
        (or with an approval signed elsewhere), as a tool's ask."""
        with self._ask_lock:
            for aid, a in self._asks_waiting().items():
                if a.get("net") == hp and a.get("caller") == "egress":
                    a["polled"] = self.gate.clock()
                    return aid                           # one ask for the same host at a time, one push
            aid = os.urandom(6).hex()
            with self._save_lock:
                self.S.setdefault("asks", {})[aid] = {"target": "net/connect to %s" % hp, "line": line,
                                                      "at": self.gate.clock(), "status": "waiting", "preview": None,
                                                      "dests": [], "salt": "", "input": None,
                                                      "polled": self.gate.clock(), "caller": "egress", "net": hp}
                self.save()
        self.notify("record")
        self.broadcast_state()
        self.push_all("ask")                             # the agent is waiting: an ask pushes at once, as a tool's
        return aid

    def _net_still_asks(self, hp):
        lst = self.net.list() or {}
        for (h, p), e in ((lst or {}).get("hosts") or {}).items():
            if N.key_of(h, p) == hp:
                return bool(e.get("ask"))
        return False

    def net_ask_status(self, aid):
        """The proxy polls the ask it waits on: waiting, approved (once), or refused, with why."""
        with self._ask_lock:
            a = (self.S.get("asks") or {}).get(aid) if isinstance(aid, str) else None
            if not a or a.get("caller") != "egress":
                return {"status": "unknown", "line": "refused: no such ask"}
            if a["status"] == "waiting":
                a["polled"] = self.gate.clock()
            self._asks_waiting()                         # expiry and overtaking, as for any ask
            if a["status"] in ("waiting", "approved"):
                return {"status": a["status"]}
            return {"status": "refused", "line": "refused: the owner didn't allow this connection (%s)" % (
                "declined" if a["status"] == "declined" else a["status"])}

    def net_summary(self):
        b = self.k.P().read("lock/caps.json")
        stored = json.loads(b) if b is not None else {}
        n = stored.get("net")
        return {"signed": n is not None, "problem": N.net_problem(n) if n is not None else None,
                "warnings": (N.warnings(n) if n is not None else []) + (
                    [self.net.unreadable_line()] if self.net.broken else []), "hosts": len((n or {}).get("hosts") or {})
                if isinstance(n, dict) else 0, "tried": len(self.net.tried()["hosts"]),
                "pending": bool(self.net_pending()), "state_problem": self.net.broken,
                # what was refused while the state can't be read (round 7 review, L2): on the page and in status
                "unreadable": self.net.unreadable()}

    def net_view(self):
        """The allowlist in force, today's counts by host, the hosts tried and refused (one item), the warnings."""
        b = self.k.P().read("lock/caps.json")
        stored = json.loads(b) if b is not None else {}
        n = stored.get("net")
        return {"net": N.canonical(n), "problem": N.net_problem(n) if n is not None else None,
                "state_problem": self.net.broken,
                "warnings": (N.warnings(n) if n is not None else []) + (
                    [self.net.unreadable_line()] if self.net.broken else []), "defaults": dict(N.LIMIT_DEFAULTS),
                "unreadable": self.net.unreadable(),
                "today": self.net.today(), "tried": self.net.tried(), "pending": self.net_pending(),
                # every line the owner ticked, refused hosts and proposed lines alike: one signature adds them all
                "ticked": self.net_ticked()}

    def net_caps_moved(self):
        """A tick never outlives the change it was for (round 9 review, M1): every host whose signed state moved since
        the daemon last looked (added or removed, by any route) loses its tick, add and remove alike. Called when any
        approval is recorded, and at each of the watch's ticks."""
        now = self.net._signed_keys()
        # every writer of the ticks takes the allowlist's lock (round 11 review, L6); the state is written after it
        with self.net.lock:
            seen = self.S.get("net_signed_seen")
            if isinstance(seen, list) and set(seen) == now:
                return
            moved = now ^ set(seen) if isinstance(seen, list) else set()
            t = self.S.get("net_ticked") or {}
            self.S["net_ticked"] = {"add": [k for k in t.get("add") or [] if k not in moved],
                                    "remove": [k for k in t.get("remove") or [] if k not in moved]}
            # a proposed line signed leaves the proposal itself (round 10 review, L2): removed later, it isn't proposed
            # again; the proposal goes when it has no line left
            p = self.S.get("net_pending")
            if isinstance(p, dict) and moved:
                canon = lambda k: N.canon_key(k) or k
                p["add"] = [k for k in p.get("add") or [] if not (canon(k) in moved and canon(k) in now)]
                p["remove"] = [k for k in p.get("remove") or [] if not (canon(k) in moved and canon(k) not in now)]
                keys = set(p["add"]) | set(p["remove"])
                for f in ("fields", "sources", "origins", "origin_ids"):
                    if isinstance(p.get(f), dict):
                        p[f] = {k: v for k, v in p[f].items() if k in keys}
                p["typed"] = [k for k in p.get("typed") or [] if k in keys]
                if not keys:
                    self.S.pop("net_pending", None)
            self.S["net_signed_seen"] = sorted(now)
        self.save()

    def net_ticked(self, save=True):
        """The lines the owner ticked that can still be signed: {"add": [...], "remove": [...]}."""
        t = self.S.get("net_ticked") or {}
        p = self.net_pending() or {}
        tried = {h["host"] for h in self.net.tried()["hosts"] if not (h.get("cant") or h.get("not_offered"))}
        signed = self.net._signed_keys()
        add = [k for k in t.get("add") or [] if k not in signed and (k in tried or k in (p.get("add") or []))]
        remove = [k for k in t.get("remove") or [] if k in signed and k in (p.get("remove") or [])]
        if add != list(t.get("add") or []) or remove != list(t.get("remove") or []):
            with self.net.lock:
                cur = self.S.get("net_ticked") or {}
                # tidied under the lock, from the ticks as they are now (a tick taken meanwhile stays)
                self.S["net_ticked"] = {"add": [k for k in cur.get("add") or [] if k in add or k not in
                                                (t.get("add") or [])],
                                        "remove": [k for k in cur.get("remove") or [] if k in remove or k not in
                                                   (t.get("remove") or [])]}
            if save:
                self.save()
        return {"add": add, "remove": remove}

    def net_tick(self, key, on, what="add"):
        """The owner ticks (or unticks) a line on the page: a refused host or a proposed line. Kept by the daemon, so a
        flood of refusals never drops it and a reload keeps it; nothing is signed until the owner signs."""
        k = N.canon_key(key) if isinstance(key, str) else None
        if k is None or what not in ("add", "remove") or not isinstance(on, bool):
            raise Refused(400, "A tick is a line (HOST or HOST:PORT), add or remove, and on or off.", "bad-call")
        # read, checked and pinned under the allowlist's lock (round 9 review, L2; round 10, L4): a refusal can't take
        # the line's place between the look and the tick, and two ticks at once both stay
        with self.net.lock:
            p = self.net_pending() or {}
            cur = self.net_ticked(save=False)
            if on:
                if what == "add":
                    item = next((h for h in self.net.tried()["hosts"] if h["host"] == k), None)
                    if not (k in (p.get("add") or []) or (item and not (item.get("cant") or item.get("not_offered")))):
                        if item:
                            why = (": it can't be signed (%s)" % item["cant"] if item.get("cant") else
                                   ": %s" % item["not_offered"])
                            raise Refused(400, "%s isn't a line waiting to be ticked%s." % (N.esc(k)[:80], why),
                                          "bad-call")
                        was, since = self.net.was_listed(k)
                        raise Refused(400, "%s %s To add it, type it under the list." % (N.esc(k)[:80], {
                            "gone": "has gone from the list: a full list keeps the hosts refused most often lately, "
                                    "and other hosts took its place.",
                            "since": "was not on the list since %s." % since,
                            "maybe": "isn't on the list now: if it was, it has gone (a full list keeps the hosts "
                                     "refused most often lately)."}[was]), "bad-call")
                    if k not in cur["add"] and len(cur["add"]) >= N.HOSTS_MAX:
                        raise Refused(400, "A list signs %d lines at most: untick some first." % N.HOSTS_MAX,
                                      "bad-call")
                elif k not in (p.get("remove") or []):
                    raise Refused(400, "%s isn't a line proposed for removal." % N.esc(k)[:80], "bad-call")
                if k not in cur[what]:
                    cur[what].append(k)
            elif k in cur[what]:
                cur[what].remove(k)
            self.S["net_ticked"] = cur
        self.save()                                      # after the lock: the state is copied whole as it is written
        return {"ticked": cur}

    def net_pending(self):
        """A list change proposed from the command line (allowlist import --propose, add, remove), kept for the page:
        the lines not in force yet, or None. Lines in force already are dropped from it."""
        p = self.S.get("net_pending")
        if not isinstance(p, dict):
            return None
        b = self.k.P().read("lock/caps.json")
        n = N.canonical((json.loads(b) if b is not None else {}).get("net"))
        hosts = (n or {}).get("hosts") or {} if isinstance(n, dict) else {}
        add = [k for k in p.get("add") or [] if N.canon_key(k) not in hosts]
        remove = [k for k in p.get("remove") or [] if N.canon_key(k) in hosts]
        if not add and not remove:
            # dropped under the allowlist's lock, as every writer of the proposal and its ticks (round 12 review, L5),
            # and only the proposal read here: one merged meanwhile stays, and is read again
            with self.net.lock:
                if self.S.get("net_pending") is not p:
                    return self.net_pending()
                self.S.pop("net_pending", None)
            self.save()
            return None
        return {"add": add, "remove": remove, "fields": {k: v for k, v in (p.get("fields") or {}).items() if k in add},
                "sources": {k: v for k, v in (p.get("sources") or {}).items() if k in add or k in remove},
                "origins": {k: v for k, v in (p.get("origins") or {}).items() if k in add},
                # the page groups its "tick all from" buttons by these, never by the label (round 7 review, L3)
                "origin_ids": {k: v for k, v in (p.get("origin_ids") or {}).items() if k in add},
                "typed": [k for k in p.get("typed") or [] if k in add or k in remove],
                "warnings": _model_warnings(add),
                "notes": [str(x)[:300] for x in p.get("notes") or []][:4],
                "at": p.get("at")}

    def net_reset_state(self):
        """The owner's reset of an allowlist state that can't be read (round 7 review, L2): the file kept beside it,
        the spell's totals one row, the counts started again with a row saying so."""
        try:
            out = self.net.reset_state()
        except ValueError as e:
            raise Refused(400, str(e), "bad-call") from None
        self.notify("record")
        return out

    def net_pending_clear(self):
        tried = {h["host"] for h in self.net.tried()["hosts"]}
        with self.net.lock:
            p = self.S.pop("net_pending", None) or {}
            t = self.S.get("net_ticked") or {}
            # the ticks of the lines dropped go with them; a refused host's tick stays
            self.S["net_ticked"] = {"add": [k for k in t.get("add") or [] if k in tried or k not in (p.get("add") or [])],
                                    "remove": [k for k in t.get("remove") or [] if k not in (p.get("remove") or [])]}
        self.save()
        return {"ok": True}

    def net_change(self, add=None, remove=None, fields=None, keep=False, sources=None, origins=None, typed=None,
                   ticked=None, origin_ids=None):
        """The caps decision that adds and removes allowlist lines (each HOST or HOST:PORT), the rest of the caps as
        signed: the owner signs it once, on the page or with a key elsewhere. keep: the lines are also kept for the
        page (Needs you), which opens a fresh decision for them when the owner looks: a decision lasts ten minutes,
        and the owner may sign later. origins: the files (or the record) each line came from, for the page's "tick
        all from" buttons; typed: the lines the owner typed (the only ones that start ticked on the page); ticked: the
        lines to add in the decision opened now (all of add when not given; none: no decision). A model API's host
        among the lines is warned of in the answer, before anything is signed."""
        if any(not isinstance(k, str) for k in list(add or []) + list(remove or [])):
            raise Refused(400, "A host is HOST or HOST:PORT.", "bad-caps")
        # every key in its one form (HOST:443 is HOST), so a line is found however it was written (round 4, L2)
        canon = lambda k: N.canon_key(k) or k
        all_add = list(dict.fromkeys(canon(k) for k in add or []))
        remove = list(dict.fromkeys(canon(k) for k in remove or []))
        fields = {canon(k): v for k, v in fields.items()} if isinstance(fields, dict) else {}
        typed = [canon(k) for k in typed if isinstance(k, str)] if isinstance(typed, list) else typed
        ticked = [canon(k) for k in ticked if isinstance(k, str)] if isinstance(ticked, list) else ticked
        if isinstance(sources, dict):
            sources = {canon(k): v for k, v in sources.items() if isinstance(k, str)}
        if isinstance(origins, dict):
            origins = {canon(k): v for k, v in origins.items() if isinstance(k, str)}
        if isinstance(origin_ids, dict):
            origin_ids = {canon(k): v for k, v in origin_ids.items() if isinstance(k, str)}
        if ticked is not None and (not isinstance(ticked, list) or any(k not in all_add for k in ticked)):
            raise Refused(400, "ticked lines are lines to add.", "bad-caps")
        fields = fields if isinstance(fields, dict) else {}
        b = self.k.P().read("lock/caps.json")
        caps = json.loads(b) if b is not None else {}
        n = caps.get("net")
        n = json.loads(json.dumps(n)) if isinstance(n, dict) else {"hosts": {}}
        hosts = n.setdefault("hosts", {})
        raw = {canon(k): k for k in hosts}               # each signed line by its one form, as it was written
        removed = {}                                     # each line removed, as it was signed (round 14 review)
        for key in remove:
            if key not in raw:
                raise Refused(400, "%s isn't on the allowlist." % key[:80], "bad-caps")
            r = raw.pop(key)
            removed[r] = hosts.pop(r)
        # signed already, however written: not in the decision, and named in the answer (round 14 review, L1)
        already = {k: hosts[raw[k]] for k in all_add if k in raw}
        all_add = [k for k in all_add if k not in raw]
        # a line that can't be signed is dropped, saying which and why, and the rest kept (round 5 review, L1): one
        # planted line can't block the owner's others, settings that aren't an object included (round 14, L6)
        dropped = []
        for key in list(all_add):
            f = fields.get(key)
            why = ("its settings are written as %s, not as {name: number, ...}" % type(f).__name__
                   if f is not None and not isinstance(f, dict) else
                   N.net_problem({"hosts": {key: dict(f or {})}}))
            if why:
                dropped.append({"line": key[:200], "why": why})
                all_add.remove(key)
        if isinstance(ticked, list):
            ticked = [k for k in ticked if k in all_add]
        # the cap of 256 lines is on what is signed, not on what is proposed (round 6 review, L3): a proposal keeps
        # every line for the page (PENDING_MAX at most, the typed and ticked lines first), with a note when it couldn't
        # all be signed at once; the decision below is checked as any limits change is
        notes = []
        if len(hosts) + len(all_add) > N.HOSTS_MAX:
            notes.append("a list signs %d lines at most: %d are signed and %d proposed, so tick at most %d" % (
                N.HOSTS_MAX, len(hosts), len(all_add), max(0, N.HOSTS_MAX - len(hosts))))
        first = set(typed if isinstance(typed, list) else []) | set(ticked if isinstance(ticked, list) else [])
        kept = [k for k in all_add if k in first] + [k for k in all_add if k not in first]
        if len(kept) > PENDING_MAX:
            notes.append("%d proposed lines past the first %d weren't kept for the page (the typed and ticked ones "
                         "first)" % (len(kept) - PENDING_MAX, PENDING_MAX))
            kept = kept[:PENDING_MAX]
        now_add = all_add if ticked is None else [k for k in all_add if k in ticked]
        all_add = kept
        if ticked is None and not now_add and not remove:
            if dropped:
                raise Refused(400, dropped[0]["why"], "bad-caps")
            raise Refused(400, "Every line is on the allowlist already (an entry written HOST:443 is HOST).",
                          "bad-caps")
        dec_fields = {k: dict(fields.get(k) or {}) for k in now_add}
        pending_dropped = []
        waited = []                                      # ticked lines that were waiting already (round 14, L2)
        if keep:
            new = {"fields": {k: fields.get(k) or {} for k in all_add},
                   "sources": _sources(sources, all_add + remove),
                   "origins": _origins(origins, all_add),
                   "origin_ids": _origin_ids(origins, origin_ids, all_add)}
            new_typed = [k for k in typed if k in all_add + remove] if isinstance(typed, list) else []
            with self.net.lock:                          # every writer of the ticks takes it (round 11 review, L6)
                # joined to the proposal waiting, never put in its place (round 10 review, L3), and never changing a
                # line already waiting (round 11 review, M1): a new proposal naming it leaves it as it is (fields,
                # sources, typed mark, tick), saying so if its settings differ; a --tick on it ticks it as it waits
                # (round 12 review, M1); only the owner's own typing (allowlist add) replaces it, and the line
                # replaced loses its page tick
                old = self.S.get("net_pending") if isinstance(self.S.get("net_pending"), dict) else {}
                signed_now = set(raw)
                o_add = [k for k in old.get("add") or [] if canon(k) not in signed_now and k not in remove]
                o_rem = [k for k in old.get("remove") or [] if canon(k) in signed_now and k not in all_add]
                o_f = old.get("fields") or {}
                replaced, left = [], []
                for k in all_add:
                    if k in o_add and (fields.get(k) or {}) != (o_f.get(k) or {}):
                        (replaced if k in new_typed else left).append(k)
                fresh = set(all_add + remove) - (set(o_add) | set(o_rem)) | set(replaced)
                t = self.S.get("net_ticked") or {}
                ta = [k for k in t.get("add") or [] if k not in replaced]
                tr = list(t.get("remove") or [])
                o_typed = [k for k in old.get("typed") or [] if k not in replaced]
                # the typed and ticked lines, waiting or new, go first and are never left out (round 11, L5)
                prio = [k for k in all_add if k in first and k in fresh] + \
                    [k for k in o_add if k in o_typed or k in ta or (k in first and k not in fresh)]
                prio = list(dict.fromkeys(prio))
                rest = [k for k in o_add if k not in prio] + [k for k in all_add if k not in prio and k not in o_add]
                room = max(0, PENDING_MAX - len(prio))
                if len(rest) > room:
                    pending_dropped = rest[room:]
                    rest = rest[:room]
                    notes.append("%d lines past the %d kept for the page weren't kept (the typed and ticked ones "
                                 "never are): %s%s" % (len(pending_dropped), PENDING_MAX,
                                                       ", ".join(N.esc(k)[:80] for k in pending_dropped[:10]),
                                                       " and more" if len(pending_dropped) > 10 else ""))
                add_m = prio + rest
                rem_m = list(dict.fromkeys(remove + o_rem))
                keys = set(add_m) | set(rem_m)
                merged = {"add": add_m, "remove": rem_m}
                for f in ("fields", "sources", "origins", "origin_ids"):
                    d = {k: v for k, v in (old.get(f) or {}).items() if k in keys and k not in fresh}
                    d.update({k: v for k, v in new[f].items() if k in keys and k in fresh})
                    merged[f] = d
                # the owner's own typing (allowlist add) marks a line as typed; a --tick is a tick, never typing
                # (round 12 review, M1)
                merged["typed"] = [k for k in list(dict.fromkeys(o_typed + new_typed)) if k in keys]
                now_ticked = set(ticked) if isinstance(ticked, list) else set()
                for k in left:
                    if k in now_ticked:
                        notes.append("%s is waiting already with other settings; left as it was, and ticked as it "
                                     "waits: %s" % (N.esc(k)[:80], N.esc(json.dumps(o_f.get(k) or {},
                                                                                     sort_keys=True))[:200]))
                    else:
                        notes.append("%s is waiting already with other settings; left as it was" % N.esc(k)[:80])
                for k in replaced:
                    notes.append("%s was waiting with other settings; replaced by the settings you typed, which this "
                                 "command's decision signs; its tick on the page was taken off (tick it again there "
                                 "to sign it from the page)" % N.esc(k)[:80])
                n_old = len([k for k in o_add + o_rem if k not in fresh and k not in all_add + remove])
                if n_old:
                    notes.append("%d lines already waiting stay with these" % n_old)
                merged["notes"] = list(notes)
                merged["at"] = now_iso()
                self.S["net_pending"] = merged
                # a line the owner typed, or ticked with --tick, starts ticked; nothing else does (the 20 Dec
                # decision keeps ticks here); a line replaced by typing starts unticked
                for k in new_typed + [k for k in all_add if k in now_ticked and k not in new_typed]:
                    if k in replaced:
                        continue
                    if k in add_m and k not in ta and len(ta) < N.HOSTS_MAX:
                        ta.append(k)
                    elif k in rem_m and k not in tr:
                        tr.append(k)
                self.S["net_ticked"] = {"add": ta, "remove": tr}
                # the decision opened now holds the lines as they wait (a line kept as it was keeps its settings)
                for k in now_add:
                    if k in merged["fields"]:
                        dec_fields[k] = dict(merged["fields"][k] or {})
                waited = [k for k in now_add if k in o_add and k not in replaced]
            self.save()
            self.notify("record")
        for key in now_add:
            hosts.setdefault(key, dec_fields.get(key) or {})
        if ticked is not None and not now_add and not remove:
            # nothing ticked (or every ticked line signed already): the page has every line; no decision opened
            return {"pending": True, "warnings": _model_warnings(all_add), "dropped": dropped, "notes": notes,
                    "pending_dropped": pending_dropped, "signs": {}, "already": already, "waited": []}
        caps["net"] = n
        v = self.caps_view(caps)
        v["warnings"] = _model_warnings([k for k in hosts if k in now_add])
        # each line added as the decision signs it, for the command line to print (round 13 review, L2)
        v["signs"] = {k: hosts[k] for k in now_add if isinstance(hosts.get(k), dict)}
        # and what else the command line says of its lines (round 14 review, L1, L2, and the change lines)
        v["already"] = already
        v["waited"] = waited
        v["removes"] = removed
        v["dropped"] = dropped
        v["notes"] = notes
        v["pending_dropped"] = pending_dropped
        return v

    def net_record_hosts(self):
        """The hosts refused on the record (and counted, not yet written), for allowlist import --from-record."""
        lst = self.net.list() or {}
        signed = {N.key_of(h, p) for h, p in ((lst or {}).get("hosts") or {})}
        add, left = N.record_hosts(self.k.rows("calls"), self.net.counted_now(), signed)
        return {"add": add, "left": left}

    # ------------------------------------------------------------------ tool calls (D17)
    def _lifted(self):
        with self.gate.lock:
            self.gate.s["tool_times"] = []               # a burst's calls before the lift don't count again (M4)
            self.gate._save()

    def tool_call(self, *a, **kw):
        """One tool call, judged. Whether it shares a waiting ask, and the ask it makes, are decided together, with
        no closing of an ask in between, so every ask made is counted (round 15 red team M2)."""
        with self._ask_lock:
            rid = kw.pop("rid", None)
            sha = kw.pop("map_sha256", None)
            server0 = a[0] if a else kw.get("server")
            if kw.get("caller") == "broker" and isinstance(server0, str) and \
                    (self.S.get("pinned_maps") or {}).get(server0) != sha and T.pinned_map(server0, sha):
                # the broker's pinned map for this server (it serves only a server whose pin holds): kept, so the
                # hook's route reads the same map after a restart (J19 item 1)
                self.S.setdefault("pinned_maps", {})[server0] = sha
                T.BROKER_PINS[server0] = True
                self.S.setdefault("broker_pins", {})[server0] = True
                self.save()
            elif kw.get("caller") == "broker" and isinstance(server0, str) and \
                    (self.S.get("pinned_maps") or {}).get(server0) == sha and T.BROKER_PINS.get(server0) is False:
                T.BROKER_PINS[server0] = True            # a check: its pin holds again (J22 BX-M1)
                self.S.setdefault("broker_pins", {})[server0] = True
                self.save()
            if not (kw.get("caller") == "broker" and kw.get("refuse") is None and kw.get("bad") is None and
                    isinstance(rid, str) and re.fullmatch(RID, rid)):
                return self._tool_call(*a, **kw)
            # the broker's request id (J6 item 17): a check asked again with the same id, because its answer was lost
            # on the way back, gets the answer it was given, never a second judgement; a call it let run carries
            # that id as its own, so the broker can mark it stopped by it even if the answer never arrives
            now = self.gate.clock()
            seen = getattr(self, "_rids", None)
            if seen is None:
                seen = self._rids = {}
            # kept twice the fifteen minutes: a ran asked for again past them is told stopped, never judged as a
            # new call under the same id (J7 item 2)
            for k in [k for k, (t, _) in seen.items() if now - t > 2 * RID_KEPT_S]:
                seen.pop(k, None)
            if rid in seen:
                v = dict(seen[rid][1])
                if v.get("verdict") == "ask":
                    self._join_ask(v.get("ask"), rid)
                return self._ran_again(rid, v) if v.get("verdict") == "ran" else v
            if self.gate.ran_kept(rid):
                # judged before a restart: its id is all that's kept
                return self._ran_again(rid, {"verdict": "ran", "call": rid})
            old = self._judged_before(rid)
            if old is not None:
                return old
            v = self._tool_call(*a, call_id=rid, **kw)
            if len(seen) < RID_MAX:
                seen[rid] = (now, dict(v))
            if v.get("verdict") in ("refused", "paused", "ask"):
                # kept with the gate's state too, so a daemon restarted since gives the same verdict back, and no
                # second row is written for this one call (J22 L4)
                try:
                    self.gate.judged_keep(rid, v["verdict"], v.get("ask"))
                except OSError:
                    pass
            return v

    def broker_maps(self, maps):
        """The broker's pinned maps, when it starts, after each pin and whenever what it says changes (J22 BX-M1):
        {server: {"sha256", "holds"}}. Kept with the daemon's state, so status and the page say what judge will do
        with the map the broker pins now, never what it did before an upgrade the broker has already started on."""
        with self._ask_lock:
            taken = T.broker_pins(maps)
            self.S.setdefault("pinned_maps", {}).update(taken)
            self.S["broker_pins"] = {k: v for k, v in T.BROKER_PINS.items() if isinstance(v, bool)}
            self.save()
        self.broadcast_state()
        return {"ok": True, "taken": sorted(taken)}

    def _judged_before(self, rid):
        """A broker's check judged refused, paused or ask before the daemon restarted (gate.judged_keep): the same
        verdict, without its line (the record holds its row), never a second judgement. None if it wasn't."""
        rec = self.gate.judged(rid)
        if rec is None:
            return None
        if rec["v"] == "ask":
            a = (self.S.get("asks") or {}).get(rec.get("ask") or "")
            if a is not None and a.get("caller") == "broker":
                self._join_ask(rec["ask"], rid)
                return {"verdict": "ask", "ask": rec["ask"], "line": "waiting for the owner: %s/%s is marked "
                        "\"ask every time\"." % (a.get("server"), a.get("tool"))}
            return {"verdict": "refused", "line": "refused: this call was judged before the daemon restarted, and "
                    "the ask it waited on is gone; make it again."}
        return {"verdict": rec["v"], "line": "refused: this call was judged before the daemon restarted, and %s "
                "then (its row is on the record); it isn't judged again." % (
                    "refused" if rec["v"] == "refused" else "the agent was paused")}

    def _hold_ask(self, aid, rid):
        """rid (a broker call's request id) holds the ask aid: told its verdict, it may wait on it, so the ask is
        closed by another holder only once none is left (J22 L5)."""
        a = (self.S.get("asks") or {}).get(aid) if isinstance(aid, str) else None
        if a is None or a.get("caller") != "broker" or not (isinstance(rid, str) and re.fullmatch(RID, rid)):
            return False
        h = a.setdefault("holders", [])
        if rid in h:
            return False
        if len(h) < ASK_HOLDERS_MAX:
            h.append(rid)
            return True
        if not a.get("holders_over"):
            # more calls than it keeps by name (J23 fix reviewer F-L3): from now no close by a caller ends it; it ends
            # when nobody looks after it any more (ASK_GONE_S), or with the owner's answer
            a["holders_over"] = True
            return True
        return False

    def _join_ask(self, aid, rid):
        """_hold_ask, and the daemon's state saved with the new holder at once, so a restart never forgets a call told
        to wait on a shared ask and closes it under that call (J23 generalist G-L3)."""
        if self._hold_ask(aid, rid):
            try:
                self.save()
            except OSError:
                pass

    def _ran_again(self, rid, v):
        """A ran verdict asked for again by its request id (its answer was lost on the way back): the call may have
        waited since, so it is confirmed as broker/confirm confirms a held one (J7 item 2): the agent not paused, the
        signed list still letting it run, and within the fifteen minutes its id is kept. Else it is marked stopped
        (one row naming it, what it counted taken back) and the answer is "stopped": the broker doesn't send it.
        "marked" False: the place wasn't sound, so nothing could be written; the broker reports it stopped
        (unconfirmed) once it can."""
        try:
            c = self.broker_confirm(call=rid)
        except Refused:
            return {"verdict": "stopped", "call": rid, "marked": True,
                    "line": "refused: the daemon no longer holds this call (stopped already, or let run more than "
                            "fifteen minutes ago), so it isn't sent."}
        if c.get("ok"):
            return v
        return {"verdict": "stopped", "call": rid, "marked": c.get("stopped") is not False,
                "line": str(c.get("line") or "refused")}

    def _tool_call(self, server, tool, to=None, cls=None, same=None, preview=None, inp=None, refuse=None,
                   caller="tools", who=None, bad=None, call_id=None, count=1):
        """inp: the call's whole input, when the caller sends it (the hook does): the digest an ask binds, the
        repeats counted, and what the owner is shown are all made here from it, never taken from the caller, so an
        approval is for the call that runs (round 8 red team H3). Without it, nothing the caller says of the input
        is shown, and an ask binds no input. refuse: the tool broker stopped the call itself (T.BROKER_REFUSALS): a
        refused row, nothing asked. caller: who asks, "tools" (the hook, with tools.token) or "broker" (the tool
        broker, with broker.token): an ask is its caller's alone, never shared with or answered to the other, so the
        agent's copy of tools.token can't share, use up or close an ask the broker waits on. who: the broker's digest of
        the agent's pass and session (hex, 64 at most): the broker's ask is shared only by calls with the same who, so
        another agent's identical call can't use up its allow (J1 item 9). bad: a call refused as bad, with this line
        (the hook's route carrying refuse, which only the broker's may: J1 item 5)."""
        caller = "broker" if caller == "broker" else "tools"
        given_id = call_id                               # the broker's request id, when it sent one (J6 item 17)
        who = who if caller == "broker" and isinstance(who, str) and re.fullmatch(r"[0-9a-f]{1,64}", who) else None
        if bad is not None:
            refuse, inp = None, None
        if refuse is not None:
            # paused, list and unconfirmed only mark a held call stopped (D17): on the check they are "other" (J5 10)
            refuse = refuse if isinstance(refuse, str) and refuse in T.BROKER_REFUSALS and \
                refuse not in T.BROKER_STOP_ONLY else "other"
            inp = None                                   # nothing is shown or bound for a call that can't run
            # the broker's digest of a refused call's input: only to tell one call from another (J4 item 8)
            same = same if isinstance(same, str) and re.fullmatch(r"[0-9a-f]{64}", same) else None
        import hashlib
        if inp is not None and type(inp).__name__ != "object":
            canon = json.dumps(inp, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            # a lone surrogate (\ud800) is still read: digested as it is, shown escaped (round 9 red team L1)
            same = hashlib.sha256(canon.encode("utf-8", "surrogatepass")).hexdigest()
            # laid out only when that stays small: past the size an ask shows whole, or nested past LAYOUT_DEPTH,
            # it is shown as its digest's own compact form, so no input grows the daemon's memory before it is
            # judged (round 18 red team M1)
            if len(canon) <= ASK_WHOLE and not _deeper(inp, LAYOUT_DEPTH):
                pretty = json.dumps(inp, sort_keys=True, ensure_ascii=False, indent=1)
            else:
                pretty = canon
            pretty = pretty.encode("utf-8", "backslashreplace").decode("utf-8")
            # characters that reorder or hide text (U+202E and the like) are shown escaped, never acted on (r11 L4)
            pretty = _CF.sub(lambda m: "\\u%04x" % ord(m.group()), pretty)
            # the page gets the input in the form its digest is made of, so it checks the input it shows is the one
            # the decision binds (round 11 reader L7), and lays it out itself
            full = canon if len(canon) <= ASK_WHOLE else None   # the canonical input's size, as D17 says (r26 L3)
            preview = pretty if len(pretty) <= ASK_SHOWN else pretty[:ASK_SHOWN] + (
                "\n... and %d characters more: the whole input is on your computer's page" % (len(pretty) - ASK_SHOWN)
                if full is not None else
                "\n... and %d characters more, too long to show anywhere (over %d): if what is shown doesn't tell you "
                "what it does, say no" % (len(pretty) - ASK_SHOWN, ASK_WHOLE))   # never claims it (round 10 M1)
        else:
            preview, full = None, None
        # the ask this call would make, worked out first: a call that shares a waiting ask isn't another ask, and
        # every other one is counted, so closing an ask and asking again is never free (round 10 red team M1)
        dests = sorted(set(T.canon(d) for d in to if isinstance(d, str))) if isinstance(to, (list, tuple)) else \
            ([T.canon(to)] if isinstance(to, str) and to else [])
        # the signed decision names the destinations by their digest (the shown list's: each surface checks it),
        # never as written, so no address goes into the signed record, and the target stays short (round 8 M5,
        # L10). The digests are salted with a salt from the daemon's own key (the same call, the same salt, so a
        # waiting ask is shared) that the surfaces get with the ask and the record never holds: an address or a
        # short input can't be guessed back from the record (round 10 reader L1)
        salt = self.gate.dest_digest("ask-salt\n%s/%s\n%s\n%s" % (server, tool, "\n".join(dests), same))[:32]
        target = "%s/%s%s" % (server, tool, " to %d destination%s sha256:%s" % (
            len(dests), "" if len(dests) == 1 else "s",
            hashlib.sha256((salt + "\n" + "\n".join(dests)).encode("utf-8", "surrogatepass")).hexdigest()[:32])
            if dests else "")                            # a lone surrogate still digests (round 15 red team L1)
        if preview is not None and isinstance(same, str) and re.fullmatch(r"[0-9a-f]{64}", same):
            # the input shown is the input that runs (H3)
            target += " · input sha256:%s" % hashlib.sha256((salt + "\n" + same).encode()).hexdigest()[:32]
        shared = any(a["target"] == target and a.get("caller", "tools") == caller and a.get("who") == who
                     for a in self._asks_waiting().values())
        # a call the broker asks about that runs is given an id: the broker names it if it stops the call before it
        # is sent, so that call is marked stopped, never judged again as a second one (J2 item 3)
        call_id = (call_id or os.urandom(8).hex()) if caller == "broker" and refuse is None and bad is None else None
        try:
            v = self.gate.tool_check(server, tool, to, cls, same, ask_shared=shared, refuse=refuse, bad_line=bad,
                                     call_id=call_id, count=count if refuse is not None else 1)
        except L.Paused as e:
            self.notify("latch")
            self.broadcast_state(only_if_paused_moved=True)
            # a place that isn't sound refuses every call, and nothing is paused: the word says which (r12 L6)
            return {"verdict": "refused" if e.line.startswith("refused") else "paused", "line": e.line}
        except ValueError as e:
            raise Refused(400, str(e), "bad-call") from None
        pending = v.pop("_pending", None)                # the new places a broker's ask counted (J3 item 7)
        if v["verdict"] == "ask":
            shown = preview
            same = next((k for k, a in self._asks_waiting().items()
                         if a["target"] == target and a.get("caller", "tools") == caller and a.get("who") == who), None)
            if same:                                     # the same call waiting already: one ask, one push (M7)
                self.S["asks"][same]["polled"] = self.gate.clock()
                self.S["asks"][same]["shared"] = True     # a stop with no rid can't be told apart now (J16 L6)
                self._join_ask(same, given_id)           # counted as it is told, not when it starts to wait (J22 L5)
                v["ask"] = same
                return v
            aid = os.urandom(6).hex()
            with self._save_lock:
                self.S.setdefault("asks", {})[aid] = {"target": target, "line": v["line"], "at": self.gate.clock(),
                                                      "status": "waiting", "preview": shown, "dests": dests,
                                                      "salt": salt,
                                                      "input": full, "polled": self.gate.clock(),
                                                      "server": server, "tool": tool, "caller": caller,
                                                      "who": who, "pending": pending,
                                                      "cls": cls if cls in T.CLASSES else None}
                self.S["asks"] = {k: a for k, a in self.S["asks"].items() if a["at"] > self.gate.clock() - 5 * WEEK_S}
                self._hold_ask(aid, given_id)            # the call told to wait on it (J22 L5)
                self.save()
            self.notify("record")
            self.broadcast_state()
            self.push_all("ask")                         # the agent is waiting: an ask pushes at once
            v["ask"] = aid
        return v

    def _asks_waiting(self):
        out = {}
        changed = False
        for aid, a in (self.S.get("asks") or {}).items():
            if a["status"] != "waiting" and ("input" in a or "preview" in a):
                # what the call carried (an email's body) is kept only while it waits, the preview too, and the
                # state is saved at once without it (round 22 L1)
                with self._save_lock:
                    a.pop("input", None)
                    a.pop("preview", None)
                changed = True
            if a["status"] == "waiting" and self.gate.clock() - a["at"] > K.TTL_MINUTES * 60:
                a["status"] = "expired"                  # unanswered in ten minutes: the agent is told no
                try:
                    self.k.append_later("calls", "ask-answered", {"ask": aid, "answer": "no answer"})
                except Exception:
                    pass
            elif a["status"] == "waiting" and a.get("server") and \
                    T.judge(self.gate.tools(), a["server"], a["tool"], a.get("dests") or [])[0] != "ask":
                # the signed tool list changed under it: the call isn't one that asks now, so it closes, and is
                # never allowed against the list it was judged by (round 14 red team L2)
                a["status"] = "overtaken"
                try:
                    self.k.append_later("calls", "ask-answered", {"ask": aid, "answer": "the tool list changed"})
                except Exception:
                    pass
            elif a["status"] == "waiting" and a.get("net") and not self._net_still_asks(a["net"]):
                # the signed allowlist changed under it: the host doesn't ask now (or isn't listed), so it closes
                a["status"] = "overtaken"
                try:
                    self.k.append_later("calls", "ask-answered", {"ask": aid, "answer": "the allowlist changed"})
                except Exception:
                    pass
            elif a["status"] == "waiting" and self.gate.clock() - a.get("polled", a["at"]) > ASK_GONE_S:
                # nothing has asked after it for a while: the caller stopped waiting (its own wait ran out, or it
                # died), so the agent was told no, and it can't be approved after (round 9 stranger M1)
                a["status"] = "gone"
                try:
                    self.k.append_later("calls", "ask-answered", {"ask": aid, "answer": "the caller stopped waiting"})
                except Exception:
                    pass
            elif a["status"] == "approved" and a.get("caller") == "broker" and \
                    self.gate.clock() - max(a.get("polled", a["at"]), a.get("decided", a["at"])) > ASK_GONE_S:
                # allowed, and no broker call took the allow since: every call told to wait on it has gone (with more
                # than ASK_HOLDERS_MAX, none of their closes ended it; or they died). It closes, never left open to
                # run later, and a row says it didn't run (J24 fix reviewer F-L4)
                a["status"] = "gone"
                try:
                    self.k.append_later("calls", "ask-answered", {
                        "ask": aid, "answer": "allowed after the caller stopped waiting; it didn't run"})
                except Exception:
                    pass
            if a["status"] == "waiting":
                out[aid] = a
            elif "input" in a or "preview" in a:
                with self._save_lock:
                    a.pop("input", None)
                    a.pop("preview", None)
                changed = True
            elif a.get("closed_saved") is None:
                a["closed_saved"] = 1                    # closed this pass: kept closed over a restart (round 22 L2)
                changed = True
        if changed or getattr(self, "_asks_unsaved", False):
            # a save that failed (the state changing under it each try) is tried again on the next pass, so a closed
            # ask's input never stays on disk waiting for an unrelated save (round 23 fix reviewer L4)
            self._asks_unsaved = True
            try:
                self.save()                              # its closing kept, so a restart never answers it twice (L2)
                self._asks_unsaved = False
            except Exception:
                pass
        return out

    def _ask_decided(self, aid, status):
        a = (self.S.get("asks") or {}).get(aid)
        if a and a["status"] == "waiting":
            a["status"] = status
            a["decided"] = self.gate.clock()             # an allow nobody takes closes ASK_GONE_S after (J24 F-L4)
            if status not in ("approved",):
                a.pop("input", None)                     # an approved ask keeps its input only until it runs
                a.pop("preview", None)
            self.save()
            self.notify("record")
            self.broadcast_state()

    def ask_status(self, aid, gone=False, caller="tools", refuse=None, rid=None, mine=False):
        with self._ask_lock:
            return self._ask_status(aid, gone, caller, refuse, rid, mine)

    def _not_its_ask(self, a, rid):
        """True when an ask's allow was taken by one broker call (used_by) and rid isn't that call's: a call that
        shared the ask and never took it isn't the one that ran (J15 item 2). A stop with no rid (a note a broker from
        before J15 wrote, replayed after an upgrade) is the taker's when no other call ever shared the ask: only the
        call that took an allow writes such a note, and the daemon records each ask another call shares (J16 low
        L6). An ask shared, or a rid that isn't the taker's, is never its."""
        used_by = a.get("used_by")
        if rid is None and not a.get("shared"):
            return False
        return isinstance(used_by, str) and not (isinstance(rid, str) and rid == used_by)

    def broker_stopped(self, call=None, ask=None, refuse=None, rid=None):
        """The tool broker stopped a call after the daemon judged it, before it was sent (its server restarted, or
        its pin stopped holding): call, the id the daemon gave with its ran verdict; ask, a broker's ask the owner
        allowed and the broker took. That one call is marked stopped, with one row naming it, and what it counted as
        run is taken back (J2 item 3). {"ok": True} or Refused 404 (no such call: unknown, already stopped, or past
        the time it could be). An ask is marked stopped only by the request id of the call that took its allow (rid):
        another call that shared it, and stopped, never ran it, and the call that did may have (J15 item 2)."""
        with self._ask_lock:
            try:
                if isinstance(ask, str):
                    a = (self.S.get("asks") or {}).get(ask[:32])
                    if a is None or a.get("caller", "tools") != "broker" or a["status"] != "used" or \
                            self._not_its_ask(a, rid):
                        raise Refused(404, "No such call.", "no-such-call")
                    # what it counted, kept fifteen minutes from the allow, and no longer (J3 items 7, 8)
                    row = self.gate.broker_stopped("ask:" + ask[:32], refuse, ask=ask[:32])
                    if row is not None:
                        a["status"] = "stopped"
                        self.save()
                else:
                    row = self.gate.broker_stopped(call[:32] if isinstance(call, str) else None, refuse)
                    if row is None and isinstance(call, str):
                        # no call by that id that ran, but a check the broker sent with it as its request id was
                        # judged (its answer lost on the way back): refused or paused, its row is written already;
                        # an ask, nothing ran. Nothing more is written: the broker is told the verdict (and which
                        # ask, to close as this call's: the ask stays open while another call holds it), so the call
                        # stays one row (J21 fix L3, J22 L4). Kept in memory and with the gate's state, so a restart
                        # in between changes nothing (gate.judged_keep)
                        seen = (getattr(self, "_rids", None) or {}).get(call[:32])
                        v = dict(seen[1]) if seen else None
                        if v is None:
                            rec = self.gate.judged(call[:32])
                            v = {"verdict": rec["v"], "ask": rec.get("ask")} if rec else None
                        if v and v.get("verdict") == "ask" and isinstance(v.get("ask"), str):
                            return {"ok": True, "ask": v["ask"]}
                        if v and v.get("verdict") in ("refused", "paused"):
                            return {"ok": True, "judged": v["verdict"], "line": str(
                                v.get("line") or "refused: the daemon refused this call when it judged it.")[:500]}
            except L.Paused as e:
                # the place isn't sound: nothing more is written; the broker's own events say the call was stopped
                return {"ok": False, "line": e.line}
            if row is None:
                raise Refused(404, "No such call.", "no-such-call")
            self.notify("record")
            return {"ok": True}

    def broker_confirm(self, call=None, ask=None, rid=None):
        """The tool broker held a call after the daemon let it run (ran, or an ask the owner allowed) for longer than
        the ran path's short window, and asks again right before it sends it (J4 item 2): {"ok": True} if the agent
        isn't paused and the signed list still lets it run; else that one call is marked stopped (one row naming it,
        broker paused or list, what it counted as run taken back, as broker_stopped does) and {"ok": False, "line"}.
        Refused 404 for no such call (unknown, stopped, or past the fifteen minutes it is kept: the broker then
        doesn't send it either). A no carries "stopped": whether it was marked stopped; False when the place wasn't
        sound then and nothing could be written, so the broker reports it stopped (`unconfirmed`) once it can be
        (J5 item 9)."""
        with self._ask_lock:
            key, rec, a = None, None, None
            if isinstance(ask, str):
                a = (self.S.get("asks") or {}).get(ask[:32])
                if a is None or a.get("caller", "tools") != "broker" or a["status"] != "used" or \
                        self._not_its_ask(a, rid):
                    raise Refused(404, "No such call.", "no-such-call")
                key = "ask:" + ask[:32]
                server, tool, dests, want = a.get("server"), a.get("tool"), a.get("dests") or [], ("ask", "ran")
                cls = a.get("cls")
                if not self.gate.ran_kept(key):
                    raise Refused(404, "No such call.", "no-such-call")
            elif isinstance(call, str):
                rec = self.gate.ran_kept(call[:32])
                if rec is None:
                    raise Refused(404, "No such call.", "no-such-call")
                key = call[:32]
                server, tool, dests, want = rec.get("server"), rec.get("tool"), rec.get("dests") or [], ("ran",)
                cls = rec.get("cls")
            else:
                raise Refused(404, "No such call.", "no-such-call")
            try:
                self.gate.sound()
            except L.Paused as e:
                # nothing can be written now: the broker doesn't send it, and tells broker/stopped once the place is
                # sound again (J5 item 9)
                return {"ok": False, "line": e.line, "stopped": False}
            code = None
            if self.k.latch()["paused"]:
                code = "paused"
            elif T.judge(T.stricter_class(self.gate.tools(), server, tool, cls), server, tool, dests)[0] not in want:
                # judged again as at the first check: the map's class where it is stricter (J13 generalist L8)
                code = "list"
            if code is None:
                return {"ok": True}
            try:
                row = self.gate.broker_stopped(key, code, ask=ask[:32] if a is not None else None)
            except L.Paused as e:
                return {"ok": False, "line": e.line, "stopped": False}
            if row is None:
                raise Refused(404, "No such call.", "no-such-call")
            if a is not None:
                a["status"] = "stopped"
                self.save()
            self.notify("record")
            return {"ok": False, "line": "refused: %s." % T.BROKER_REFUSALS[code], "stopped": True}

    def _ask_status(self, aid, gone=False, caller="tools", refuse=None, rid=None, mine=False):
        """The caller's look at its ask, every few seconds while it waits. gone: it stopped waiting, so the agent
        was told no and the ask can't be approved after (round 9 stranger M1). An ask is looked at only by the
        caller that made it (the hook's with tools.token, the broker's with broker.token): another's is no such ask.
        refuse: the broker closed it because the call's server moved (T.BROKER_REFUSALS), which its row says."""
        moved = None
        if gone and caller == "broker" and refuse is not None:
            moved = "the tool broker closed it before it ran: %s" % {
                "down": "its server stopped or restarted while the call waited",
                "pin": "its server's pin stopped holding while the call waited",
                "checking": "its server's tool list was still being read again",
                "pass": "the agent's pass to the broker was revoked or ran out while it waited",
                "restart": "the broker stopped or restarted while the call waited"}.get(
                refuse if isinstance(refuse, str) else "", "it gave no reason the daemon knows")
        self._asks_waiting()
        a = (self.S.get("asks") or {}).get(str(aid))
        if a is not None and a.get("caller", "tools") != ("broker" if caller == "broker" else "tools"):
            a = None
        if a is None:
            raise Refused(404, "No such ask.", "no-such-ask")
        if gone and a["status"] == "used" and caller == "broker" and isinstance(rid, str) and \
                re.fullmatch(RID, rid) and a.get("used_by") == rid:
            # the broker's call took the allow, its answer was lost, and the broker gave up: the call never ran, so
            # it is marked stopped (one row naming it, what it counted taken back), never left counted as run (J8 low
            # GEN-L2)
            code = refuse if isinstance(refuse, str) and refuse in T.BROKER_STOP_ONLY else "unconfirmed"
            try:
                row = self.gate.broker_stopped("ask:" + str(aid), code, ask=str(aid))
            except L.Paused:
                row = None
            if row is not None:
                a["status"] = "stopped"
                self.save()
                self.notify("record")
            return {"status": "gone"}
        if gone and caller == "broker" and isinstance(rid, str) and re.fullmatch(RID, rid) and \
                isinstance(a.get("holders"), list) and (a["holders"] or a.get("holders_over")):
            # the broker calls told to wait on this ask, each by its request id, counted as each was told (J22 L5):
            # this one lets go; the ask is closed only when none is left, so a call told to wait on it a moment ago
            # (not yet waiting) never finds it closed. A holder that died is never heard from again: the ask, polled
            # by nobody, closes as gone after ASK_GONE_S. Past ASK_HOLDERS_MAX, a caller not kept by name leaving
            # (the list empty by then) never ends it either: others not named may still wait (J24)
            if rid in a["holders"]:
                a["holders"].remove(rid)
            if (a["holders"] or a.get("holders_over")) and a["status"] in ("waiting", "approved"):
                return {"status": a["status"], "others": len(a["holders"]) or 1}
            # none left: closed as the last caller's close is, `mine` or not (two leaving together, each told the
            # other still held it when it asked, never leave it open: J13 fix reviewer L3)
            mine = False
        if gone and mine:
            # the broker's call leaving an ask its identical calls still wait on (J20 generalist L1): only an allow
            # its own poll took is stopped (above); the ask is otherwise left as it is, for them
            return {"status": a["status"]}
        if gone and a["status"] == "approved":
            # allowed just as the caller gave up: nothing ran, and the record says so (round 13 reader L6)
            a["status"] = "gone"
            self.k.append_later("calls", "ask-answered", {"ask": str(aid), "answer": "allowed, then " + moved if moved
                                                           else "allowed after the caller stopped waiting; it didn't "
                                                           "run"})
            self.save()
            return {"status": "gone"}
        if a["status"] == "waiting":
            a["polled"] = self.gate.clock()
            if gone:
                self.k.append_later("calls", "ask-answered", {"ask": str(aid), "answer": moved or
                                                               "the caller stopped waiting"})
                self._ask_decided(str(aid), "gone")
                return {"status": "gone"}
        if a["status"] == "approved" and a.get("server") and \
                T.judge(self.gate.tools(), a["server"], a["tool"], a.get("dests") or [])[0] != "ask":
            a["status"] = "overtaken"                    # allowed, then the list changed: it doesn't run (r14 L2)
            self.k.append_later("calls", "ask-answered", {"ask": str(aid), "answer": "allowed, then the tool list "
                                                           "changed; it didn't run"})
            self.save()
            return {"status": "overtaken"}
        if a["status"] == "approved" and self.k.latch()["paused"]:
            # paused since it was allowed: nothing runs while paused, an allowed call included (round 10 red L3)
            a["status"] = "paused"
            self.k.append_later("calls", "ask-answered", {"ask": str(aid), "answer": "paused before it ran"})
            self.save()
            return {"status": "paused"}
        rid = rid if caller == "broker" and isinstance(rid, str) and re.fullmatch(RID, rid) else None
        if a["status"] == "used" and rid is not None and a.get("used_by") == rid and not gone:
            # the broker's call that took the allow asks again, its answer lost on the way back: it is told again,
            # never "used" by another call (J6 item 17), but only once it is confirmed as a held call is: the agent
            # not paused, the list still letting it run, within the fifteen minutes an allow is kept (J7 item 2).
            # Else it is marked stopped, and the answer says so
            try:
                c = self.broker_confirm(ask=str(aid), rid=rid)
            except Refused:
                return {"status": "stopped"}
            if c.get("ok"):
                return {"status": "approved"}
            return {"status": "stopped" if c.get("stopped") is not False else "unconfirmed"}
        if a["status"] == "approved":
            if a.get("server"):
                # what it marks, the sends it counts, and the new places it counted when it asked, are kept fifteen
                # minutes under the ask's id, should the broker stop it before it is sent (J2 item 3; J3 items 7, 8).
                # Counted before the call is released: a send past the run's sends limit pauses, and it doesn't run
                # (outside review H1)
                try:
                    self.gate.asked_ran(a["server"], a["tool"], a.get("dests") or [],   # round 18 red team M3
                                        track_id="ask:" + str(aid) if a.get("caller") == "broker" else None,
                                        pending=a.get("pending"), cls=a.get("cls"))
                except L.Paused as e:
                    a["status"] = "paused"
                    a.pop("input", None)
                    a.pop("preview", None)
                    self.k.append_later("calls", "ask-answered", {"ask": str(aid), "answer": "allowed, but it "
                                                                   "would pass a sends limit: paused, it didn't run"})
                    self.save()
                    self.notify("latch")
                    return {"status": "paused", "line": str(e)}
            a["status"] = "used"                         # allowed once
            if rid is not None:
                a["used_by"] = rid
            a.pop("input", None)                         # and what it carried, gone with it (round 22 L1)
            a.pop("preview", None)
            self.save()
            return {"status": "approved"}
        return {"status": a["status"]}

    def ask_decline(self, aid):
        """No to an asked call: no signature needed to say no, and the agent is told. A row says so (reader L9)."""
        a = (self.S.get("asks") or {}).get(str(aid))
        if a and a["status"] == "waiting":
            self.k.append_later("calls", "ask-answered", {"ask": str(aid), "answer": "no"})
        self._ask_decided(str(aid), "declined")
        return {"ok": True}

    def standby_approve(self, h, approval):
        """A standby's approval of the lift or keep standby_view built: recorded through the same path as any
        approver's (the keeper checks its scope and the owner's hand-over rules again). Nothing else is taken here."""
        K._hash_form(h)
        od = self.k.open.get(h)
        # the standby surface's refusals are bounded like a phone's: 20 rows an hour, then counted (round 11 L2)
        if h in self.k.used:
            return self.k.lift(h, approval, "standby", "standby")   # recorded as already used (round 9 red L2)
        if od and od["op"] not in ("lift", "keep"):
            # a decision that is open, but not one a standby may sign: refused as out of its scope, as on any surface
            # (round 18 reader L3)
            self.k.refuse("out-of-scope", "sha256:" + h, "standby", "standby")
            raise Refused(403, "A standby signs only the lift or keep of the pause in force.", "out-of-scope")
        if not od:
            self.k.refuse("not-open", "sha256:" + h, "standby", "standby")
            raise Refused(404, "A standby signs only the lift or keep of the pause in force.", "not-open")
        key = self.k.approvers().get((approval.get("kind"), approval.get("key"))) if isinstance(approval, dict) \
            else None
        if key is None or getattr(key, "scope", None) is None:
            # only a scoped approver signs here: a full approver's key given to the standby program would lift as a
            # person, past the hand-over rules (round 11 red team L1)
            self.k.refuse("not-a-standby", "sha256:" + h, "standby", "standby")
            raise Refused(403, "The standby's route takes only a standby's key (an approver scoped to lift_once and "
                          "keep_paused). A full approver lifts on the page or the phone.", "not-a-standby")
        out = self.k.lift(h, approval, "standby", "standby")
        self.notify("latch")
        self.broadcast_state()
        return out

    # ------------------------------------------------------------------ the standby approver (D22)
    def standby_view(self):
        """What a standby needs to decide: the pause in force, the owner's hand-over rules, and the decision to sign
        (lift, or keep), built here like any other. Never anything a standby may not sign."""
        st = self.k.latch()
        caps = self.gate.caps()
        sb = caps.get("standby")
        out = {"paused": st["paused"], "standby": sb, "now": self.gate.clock(),
               # the standby keys the roles name, so the standby program refuses at start a key that isn't one
               # (round 12 stranger L9)
               "standby_keys": sorted("%s:%s" % (k.kind, k.fingerprint) for k in self.k.approvers().values()
                                      if getattr(k, "scope", None) is not None)}
        if not st["paused"] or st["pause_row"] is None:
            return out
        pause = self.k.standby_pause(st)
        out["pause"] = pause
        out["pause_line"] = st.get("line")              # the row itself: the standby checks its digest (reader L1)
        out["due"] = SB.due(caps.get("standby"), pause, time.time())
        stored = jcs.loads(self.k.P().read("lock/caps.json") or b"{}")
        # only whether each limit is signed: never the tool list's destinations (people's addresses) to a standby
        # that may run on another host (round 10 red team L2)
        tl = T.readable(stored.get("tools")) or {}
        out["signed"] = {k: 1 for k in stored if k not in ("tools", "jobs", "standby")}
        out["signed"]["jobs"] = {j: {k: 1 for k in (e if isinstance(e, dict) else {})}
                                 for j, e in (stored.get("jobs") or {}).items()}
        out["signed"]["tools"] = {"limits": {k: 1 for k in (tl.get("limits") or {})}}
        item = "lift" if SB.liftable(pause, stored) else "keep"
        if item == "keep" and pause.get("kept_by_standby"):
            out["due"] = None                            # kept already: nothing more to sign (round 7 stranger M4)
        # why it has nothing to sign, said truly (round 11 reader L1)
        out["why_not"] = None if out["due"] else (
            "the owner signed to keep this pause" if pause.get("kept_by_owner") else
            "someone paused by hand on top of it, so it waits for a person" if pause.get("held_by_hand") else
            "it kept this pause already, and keeps a pause once" if pause.get("kept_by_standby") else
            "the hand-over rules signed aren't ones the daemon can read (%s), so the standby never acts"
            % SB.standby_problem(sb) if sb is not None and SB.standby_problem(sb) else
            "the owner's rules don't hand this pause over now" if caps.get("standby") is not None else
            "no hand-over rules are signed, so the standby never acts")
        nd = None if out["due"] or pause.get("kept_by_standby") else SB.next_due(sb, pause, time.time())
        if nd and out["why_not"] == "the owner's rules don't hand this pause over now":
            # and when they will (round 17 stranger L5)
            out["why_not"] += "; they do at %s (%s)" % (SB.when_text(sb, nd[0]), nd[1])
        if out["due"]:
            d, h = self.k.lift_object(item)
            out.update({"item": item, "decision": d, "decision_hash": h})
        return out

    def standby_note(self):
        """While paused, whether and when a standby may step in, for Today and status (round 17 stranger L5)."""
        st = self.k.latch()
        if not st["paused"] or st["pause_row"] is None:
            return None
        if not any(getattr(k, "scope", None) is not None for k in self.k.approvers().values()):
            return None
        sb = self.gate.caps().get("standby")
        if sb is not None and SB.standby_problem(sb):
            return "The standby never acts: the hand-over rules signed aren't ones the daemon can read (%s)." % \
                SB.standby_problem(sb)
        if not isinstance(sb, dict):
            return None
        pause = self.k.standby_pause(st)
        if pause.get("kept_by_owner") or pause.get("held_by_hand") or pause.get("kept_by_standby"):
            return None
        stored = jcs.loads(self.k.P().read("lock/caps.json") or b"{}")
        if SB.liftable(pause, stored):
            what = "it lifts this burst once, and the agent carries on to the end of its %s" % (
                "run" if str(pause.get("period") or "").startswith("run:") else "day (UTC)")
        else:
            # what it will really do with this pause, never the hope of a lift it won't make (round 19 surfaces M3)
            what = "it keeps this pause for you, since it lifts only a burst of a minute's tool calls over a limit you " \
                   "signed, once in its period"
        if SB.due(sb, pause, time.time()):
            return "A standby may step in now if no one answers: %s." % what
        nd = SB.next_due(sb, pause, time.time())
        return nd and "A standby may step in at %s (%s) if no one answers first: %s." % (
            SB.when_text(sb, nd[0]), nd[1], what)

    def sync_device(self, d):
        items = self.needs_you(max_proposals=PHONE_PROPOSALS_MAX)
        waiting_n = sum(1 for p in self.proposals() if p["status"] == "waiting")
        alerts = [i for i in items if i["kind"] == "alert"]
        # asks next: the agent waits on each one, and it was pushed at once (round 19 surfaces M2)
        rest = [i for i in items if i["kind"] == "ask"] + [i for i in items if i["kind"] not in ("alert", "ask")]
        dg = self.digest_view()
        # the digest's lists are bounded too: the newest few, with the counts (round 12 red team M2)
        dg = dict(dg, waiting=dg["waiting"][:20], waiting_n=len(dg["waiting"]), skipped=dg["skipped"][-20:],
                  skipped_n=len(dg["skipped"]), standby=dg["standby"][:20], standby_n=len(dg["standby"]))
        st = self.status_line()
        week = self.gate.clock() - WEEK_S
        # this phone's own pushes that didn't land, never another phone's (round 21 L4)
        st["pushes_failed_week"] = sum(1 for x in self.S.get("pushes_failed", [])
                                       if x["t"] >= week and x.get("dev") == d.get("id"))
        base = {"type": "sync", "status": st, "approver": self._device_is_approver(d),
                "approver_state": self.device_state(d), "digest": dg,
                # whether this phone's alerts reach it, so it never says it gets alerts when it doesn't (round 17
                # stranger M1)
                "push": bool(d.get("push"))}
        # measured as it will be sealed (the message inside its signed wrapper, then base64): the alert always, then
        # the oldest proposals while the envelope stays under the relay's 64 KB (round 3 M1)
        kept = list(alerts)
        for it in rest:
            if sealed_size(dict(base, items=kept + [it], more=len(items) - len(kept) - 1)) > PHONE_SEALED_MAX:
                continue
            kept.append(it)
        msg = dict(base, items=kept, more=len(items) - len(kept) + max(0, waiting_n - PHONE_PROPOSALS_MAX))
        code = self._send_device(d, msg)
        if code != 200:
            self.junk[d["id"] + ":send"] = code
        return code

    def dev_tampered_sync(self, mode="text"):
        """For the end-to-end test only (serve --dev): a sync whose first proposal's text is not the text its decision
        names, as a daemon that lies would send. The phone page must refuse to approve it (pass line 9, reader L4)."""
        for d in self.S["devices"]:
            if d.get("active"):
                items = self.needs_you()
                for it in items:
                    if it["kind"] == "proposal" and it.get("text"):
                        if mode == "hash":               # a decision hash that isn't the decision's (round 6 L5)
                            it["decision_hash"] = "0" * 64
                        else:
                            it["text"] += "and one more line\n"
                        break
                self._send_device(d, {"type": "sync", "status": self.status_line(), "items": items,
                                      "approver": self._device_is_approver(d), "more": 0})
        return {"ok": True}

    def device_state(self, d):
        """approver, pending (its key waits for the owner key), or removed (paired, its key not an approver and not
        waiting: pair again to approve) (round 4 stranger M3)."""
        if self._device_is_approver(d):
            return "approver"
        if any(p.get("device") == d["id"] for p in self.S["pending"].values()):
            return "pending"
        return "removed"

    def _device_is_approver(self, d):
        return self.k.approver_by_credential(C.unb64u(d.get("credential_id") or "")) is not None

    def broadcast_state(self, only_if_paused_moved=False):
        """Ask for every phone to get a sync. Never waits for the relay: a thread sends, and asks that come together
        are sent once. The door's asks send only if the latch moved, so a paused agent's retries don't fill the
        phones' mailboxes (M7)."""
        with self._bcast:
            want = "door" if only_if_paused_moved else "all"
            self._bcast_want = "all" if "all" in (want, self._bcast_want) else want
            self._bcast.notify()

    def _broadcaster(self):
        while not self._stop:
            with self._bcast:
                while self._bcast_want is None and not self._stop:
                    self._bcast.wait(5)
                want, self._bcast_want = self._bcast_want, None
            try:
                st = self.k.latch()
                moved = st["pause_row"] != self._bcast_pause
                if want == "door" and not moved:
                    continue
                self._bcast_pause = st["pause_row"]
                for d in list(self.S["devices"]):
                    if self._recently_unpaired(d) and not d.get("told"):
                        self._tell_unpaired(d)
                    if not d.get("active"):
                        continue
                    try:
                        if moved and st["paused"]:      # every pause, by hand or by a limit, alerts (L12)
                            self._send_device(d, {"type": "alert.pause", "title": st["reason"], "since": st["since"]})
                        self.sync_device(d)
                    except Exception:
                        pass
            except Exception:
                pass

    def _inbox_loop(self, dev_id, mb):
        """One long poll per paired phone: the relay answers when something is dropped, or after 20 s."""
        while not self._stop and self.mailboxes.get(dev_id) is mb:
            d = next((x for x in self.S["devices"] if x["id"] == dev_id), None)
            if not d or not (d.get("active") or self._recently_unpaired(d)):
                self.mailboxes.pop(dev_id, None)
                return
            try:
                code, items = mb.collect(wait=20, ack=False)
            except Exception:                            # the relay's answer wasn't readable: wait and ask again (RT-L2)
                code, items = 0, []
            if code != 200:
                time.sleep(3)
                continue
            for it in items:
                # each message is handled first, then its place in the mailbox is kept and acknowledged: a daemon that
                # stops between the two reads it again at start, and its nonce, kept only now, lets it through once
                # (round 6 L11)
                msg = self._open_from_phone(d, it.get("env") if isinstance(it, dict) else None)
                if msg is None:
                    self.junk[dev_id] = self.junk.get(dev_id, 0) + 1    # counted, never a row (M2)
                else:
                    try:
                        self._handle_phone(d, msg)
                    except Exception:
                        pass
                seq = it.get("seq") if isinstance(it, dict) else None
                if isinstance(seq, int):
                    d["inbox_after"] = seq
                    d["last_seen"] = now_iso()
                    try:
                        self.save()
                    except Exception:
                        pass                             # a full disk for a moment never ends this phone's inbox (r19 L2)
                    mb.after = seq
                    try:
                        mb.ack_through(seq)
                    except Exception:
                        pass

    def _open_from_phone(self, d, env):
        """The message, if it opens with the daemon's key, is signed by the phone's own key (sent at pairing), is
        recent, and was not seen before; else None (L5)."""
        try:
            outer = json.loads(C.open_envelope(C.unb64u(d["daemon_xsk"]), env))
            m = outer["m"]
            if not C.ed25519_verify(C.unb64u(d["phone_ed"]), b"trigpoint-phone-v1\n" + m.encode(),
                                    C.unb64u(outer["sig"])):
                return None
            msg = json.loads(m)
            if not isinstance(msg, dict) or not isinstance(msg.get("ts"), int) or abs(msg["ts"] - time.time()) > 600:
                return None
            seen = d.setdefault("seen", {})
            n = str(msg.get("nonce", ""))[:32]
            if not n or n in seen:
                return None
            seen[n] = msg["ts"]
            for k_, t_ in list(seen.items()):
                if time.time() - t_ > 900:
                    seen.pop(k_, None)
            return msg                                   # saved with the mailbox's place, after it is handled
        except Exception:
            return None

    def _handle_phone(self, d, msg):
        t = msg.get("type")
        re_ = str(msg.get("nonce", ""))[:32]             # the request a result answers (RT-M4)
        if not d.get("active"):
            # an unpaired phone: what it asks for is refused, an approval is a refused row (pass line 6), and it is
            # told again that it is unpaired (round 3 L3)
            if t == "decision.approve":
                h = str(msg.get("hash", ""))
                try:
                    K._hash_form(h)
                    self.k.refuse("unpaired", "sha256:" + h, "phone", d["id"])
                except Refused:
                    pass
            self._send_device(d, {"type": "decision.result", "ok": False, "code": "unpaired", "re": re_,
                                  "why": "This phone was unpaired, so it can't approve or pause anything."})
            self._tell_unpaired(d)
            self.save()
            return
        try:
            if t == "decision.approve":
                out = self.approve(str(msg.get("hash", "")), msg.get("approval") or {}, "phone", d["id"])
                self._send_device(d, {"type": "decision.result", "ok": True, "title": out["title"], "re": re_,
                                      "hash": str(msg.get("hash", "")), "recorded": out["recorded"],
                                      "row": out["seq"], "log": out["log"]})
            elif t == "decision.decline_view":
                if len(self.k.proposal_text(str(msg.get("id", "")))) > PHONE_TEXT_MAX:
                    raise Refused(413, "That proposal is too long for the phone. Decline it on your computer.",
                                  "too-long")                                       # reader L7
                v = self.decline_view(str(msg.get("id", "")), msg.get("reason"), msg.get("line", ""))
                self._send_device(d, {"type": "decision.view", **v, "id": msg.get("id"), "re": re_})
            elif t == "latch.pause":
                self.pause(by=d["name"], surface="phone", reason="Paused from the phone")
                self._send_device(d, {"type": "decision.result", "ok": True, "title": "Paused", "re": re_,
                                      "recorded": now_iso()})
            elif t == "ask.decline":
                self.ask_decline(str(msg.get("id", ""))[:32])
                self._send_device(d, {"type": "decision.result", "ok": True, "title": "Told the agent no", "re": re_,
                                      "recorded": now_iso()})
            elif t == "sync.request":
                self.sync_device(d)
            elif t == "push.subscribe":
                sub = msg.get("subscription")
                if isinstance(sub, dict) and self.push_ok(sub):
                    d["push"] = {"endpoint": sub["endpoint"], "keys": {"p256dh": sub["keys"]["p256dh"],
                                                                        "auth": sub["keys"]["auth"]}}
                    self.save()
        except Refused as r:
            self._send_device(d, {"type": "decision.result", "ok": False, "why": r.msg, "code": r.why, "re": re_})
        except Exception as e:                           # a malformed message never stops the inbox (M1)
            self._send_device(d, {"type": "decision.result", "ok": False, "code": "bad-message", "re": re_,
                                  "why": "That message wasn't one the daemon reads (%s)." % type(e).__name__})

    # ------------------------------------------------------------------ runs, marked by the job's runner
    def runs(self, parts, j):
        job = str(j.get("job", ""))
        try:
            if parts == ["start"]:
                try:
                    return {"run": self.gate.start_job_run(job)}
                except L.Paused as e:
                    # skipped and noted, never stacked to run after the lift (D20)
                    raise Refused(409, "%s. The %s job's run is skipped: it doesn't run later either." % (
                    e.line.rstrip("."), job), "paused") from None
            if parts == ["end"]:
                return self.gate.end_job_run(job)
        except L.Paused as e:
            raise Refused(409, e.line, "paused") from None
        except ValueError as e:
            raise Refused(400, str(e), "bad-run") from None
        raise Refused(404, "No such call.", "no-such-call")

    # ------------------------------------------------------------------ views
    def today(self):
        self.k.guard()
        day = self.gate._day_start()
        spend, calls = self.gate._spent(day)
        caps = self.gate.caps()
        return {"spend": round(spend, 4), "cap": caps["day_cents"] / 100, "calls": calls,
                "calls_cap": caps["day_calls"], "paused": self.k.latch(),
                "waiting": sum(1 for p in self.proposals() if p["status"] == "waiting"),
                "waiting_ids": [p["id"] for p in self.proposals() if p["status"] == "waiting"][:20],   # r22 L5
                "signing": bool(self.local_credentials()), "pending": len(self.S["pending"]),
                "phones": sum(1 for d in self.S["devices"] if d.get("active")),
                "last_checkpoint": self._last_checkpoint(), "unsigned": self.gate.unsigned(),
                "unsound": self.k.unsound,                # shown on every surface (round 6 M1)
                "asks": self.ask_counts(), "digest": self.digest_settings(),
                "approvers": len(self.k.approvers()),     # one only: the page asks for a second before going live
                # a standby can't approve a change, so it is never the second approver (round 7 stranger L7)
                "second_approver": sum(1 for k in self.k.approvers().values() if getattr(k, "scope", None) is None) < 2,
                "standby_keys": sum(1 for k in self.k.approvers().values() if getattr(k, "scope", None) is not None),
                "kept_by_owner": self.k.latch()["paused"] and self.k.standby_pause()["kept_by_owner"],
                "disc_full": self.k.disc_full(),         # members and limit, past 90% (round 16 red team H2)
                # a signed tool list that can't be read: every tool call is refused until one that can is signed (B3)
                "tools_problem": T.signed_problem(self.gate.caps().get("tools")),
                "held_by_hand": self.k.latch()["paused"] and self.k.standby_pause()["held_by_hand"],
                "phones_pushing": sum(1 for d in self.S["devices"] if d.get("active") and d.get("push")),
                "standby_note": self.standby_note(),
                "asks_waiting": [dict(i, input=((self.S.get("asks") or {}).get(i["id"]) or {}).get("input"))
                                 for i in self.needs_you() if i["kind"] == "ask"],
                "digest_view": self.digest_view(),
                "net": self.net_summary(),
                "to_put_in": self.to_put_in(), "waived": sorted("%s:%s" % w for w in self.k.waived()
                                                                if w[1] in (self.gate.day_period(), self.gate.month_period()))}

    def to_put_in(self):
        """Accepted proposals whose change hasn't been signed yet: they still need the owner (round 3 stranger M3)."""
        return [p["id"] for p in self.proposals() if p["status"] == "accepted" and not p["put_in"]]

    def _last_checkpoint(self):
        m = self.k.P().read("manifest.json")
        return jcs.loads(m).get("as_of") if m else None

    def record(self, kind=None, limit=200):
        """The disc's rows, newest first: the lock, growth and daemon logs, as labels (never content)."""
        out = []
        for log in ("lock", "growth", K.DAEMON_LOG, "calls"):
            for r in self.k.rows(log):
                d = r["data"] if isinstance(r.get("data"), dict) else {}
                by_standby = isinstance(d.get("standby"), str)
                # every row says what it was, and who: a standby's act with its reason (round 13 reader L4); the
                # calls log too, naming tools, never destinations
                more = {
                    "lift": ("Pause lifted once by the standby approver (%s)" % d["standby"]) if by_standby else
                    "Pause lifted by %s, from %s" % (key_word(d.get("approval")), d.get("surface", "?")),
                    "kept": ("Kept paused by the standby approver (%s)" % d["standby"]) if by_standby else
                    "Kept paused, signed",
                    "held": "Paused by hand on top of the limits' pause, held for a person: %s" % d.get("reason", ""),
                    "call": "Allowed an asked call once",
                    "skipped": "Run of %s skipped while paused" % d.get("job", ""),
                    "tool": "Tool call %s/%s: %s%s" % (d.get("server", ""), d.get("tool", ""), d.get("verdict", ""),
                                                      " (%s)" % d["why"] if d.get("why") else ""),
                    "ask-answered": "Asked call answered: %s" % d.get("answer", ""),
                    "refused-count": "Refused calls counted, not each a row: %s" % d.get("count", ""),
                }
                label = dict({"roles": "Approvers set", "change": "Changed %s" % d.get("target", ""),
                         "propose": "Proposal %s" % d.get("id", ""), "accept": "Accepted %s" % d.get("id", ""),
                         "decline": "Declined %s" % d.get("id", ""), "refused": "Refused: %s" % d.get("why", ""),
                         "pause": d.get("reason", "") if str(d.get("reason", "")).startswith("paused") else
                         "Paused: %s" % d.get("reason", ""), "lift": "Pause lifted",
                         "run": "Run of %s: US$%.2f, %s model calls, %s tool calls, %s s%s" % (
                             d.get("job"), d.get("usd_micros", 0) / 1e6, d.get("calls"), d.get("tool_calls", 0),
                             d.get("seconds"), ", learning" if d.get("learning") else ""),
                         "over": "Over a limit while paused: %s" % d.get("line", ""),
                         "closed": "Closed %s with nothing put in" % d.get("growth", "")}, **more).get(
                    r["type"], r["type"])
                out.append({"log": log, "seq": r["seq"], "t": r["time"], "kind": r["type"], "detail": label,
                            "decision_hash": A_hash(d)})
        out.sort(key=lambda x: x["t"], reverse=True)
        if kind:
            out = [x for x in out if x["kind"] == kind]
        return out[:limit]

    def check_record(self):
        with self.k.lock:                                # never in the middle of a row and its signature (round 3 M4)
            self.k.flush()
            return self._check_record()

    def _check_record(self):
        disc, rep = checker.read_place(self.k.path)
        rep = checker.check(disc, rep)
        lifts = K.check_lifts(self.k.path)
        bad_lifts = [i for i, why in lifts if why]
        word = rep.result if hasattr(rep, "result") else ("fails" if rep.failures else "consistent")
        return {"verdict": word, "failures": [str(f) for f in rep.failures][:20], "lifts": len(lifts),
                "lifts_failing": bad_lifts}

    def export_disc(self, folder):
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, "%s-%s.disc" % (self.disc_id(), now_iso().replace(":", "")))
        with self.k.lock:
            self.k.flush()
            place.export(self.k.path, path)
        os.chmod(path, 0o600)                            # D13 (round 3 stranger L1)
        return {"ok": True, "path": path}


LIMIT_WORDS = {"day_cents": "day spend", "month_cents": "month spend", "day_calls": "day's calls",
               "run_cents": "run spend", "run_calls": "run's calls", "run_s": "run time"}


def key_word(appr):
    """Which kind of key approved, and its short fingerprint, for the Record page (round 15 stranger L5)."""
    if not isinstance(appr, dict):
        return "an approver"
    kind = {"webauthn-es256": "a passkey", "es256": "an es256 key", "ed25519": "an ed25519 key"}.get(
        appr.get("kind"), "an approver")
    fp = str(appr.get("key") or "")
    return "%s (%s)" % (kind, fp.split(":")[-1][:12]) if fp else kind


def waives(st):
    """What lifting this pause lets go past, for the rest of its period (D12, reader L8), or None."""
    if not st.get("limit") or not st.get("period"):
        return None
    return {"limit": LIMIT_WORDS.get(st["limit"], st["limit"]), "period": st["period"].split(":")[0]}


def sealed_size(msg):
    """The bytes of msg once signed, wrapped and sealed, as _send makes it (an upper bound by a few bytes)."""
    m = json.dumps(dict(msg, ts=int(time.time()), seq=10 ** 13))
    outer = json.dumps({"m": m, "pub": "A" * 43, "sig": "A" * 86}).encode()
    return 4 * ((len(outer) + 16 + 2) // 3) + 200


def _file_h(path):
    try:
        with open(path) as f:
            return json.load(f).get("h")
    except (OSError, ValueError, AttributeError):
        return None


def _origins(origins, keys):
    """Each line's origins (the file it came from, or the record), plain text, at most five of 200 characters."""
    out = {}
    if not isinstance(origins, dict):
        return out
    for k in keys:
        v = origins.get(k)
        if isinstance(v, list):
            out[k] = [N.label(x) for x in v[:5] if isinstance(x, str)]
    return out


def _origin_ids(origins, ids, keys):
    """Each line's origins' ids, one for each of its origins (round 7 review, L3): as the command line gave them (it
    has each origin's whole text), or else from the text the daemon has."""
    out = {}
    if not isinstance(origins, dict):
        return out
    for k in keys:
        v = origins.get(k)
        if not isinstance(v, list):
            continue
        v = [x for x in v[:5] if isinstance(x, str)]
        given = ids.get(k) if isinstance(ids, dict) else None
        if isinstance(given, list) and len(given) >= len(v) and \
                all(isinstance(i, str) and re.fullmatch(r"[0-9a-f]{32}", i) for i in given[:len(v)]):
            out[k] = list(given[:len(v)])
        else:
            out[k] = [N.origin_id(x) for x in v]
    return out


def _model_warnings(keys):
    """What the owner is told before signing a model API's host (round 3 review, L5)."""
    out = []
    for k in keys:
        try:
            host = N._split_hp(k)[0]
        except (ValueError, TypeError):
            continue
        if N.model_api(host.strip("[]")):
            out.append("%s is a model's API: the agent would reach a model there around the door, so the door's "
                       "spend limits and its record wouldn't cover it (the list of model APIs is a best effort: a "
                       "host it doesn't name may be one too)" % k)
    return out


def _sources(sources, keys):
    """Where each proposed allowlist line came from, as the command that proposed it said: plain text, at most five a
    line of 200 characters each, for the page to show beside the line (D24)."""
    out = {}
    if not isinstance(sources, dict):
        return out
    for k in keys:
        v = sources.get(k)
        if isinstance(v, list):
            out[k] = [N.label(x) for x in v[:5] if isinstance(x, str)]
    return out


def caps_changes(now, after, path=""):
    """Every named number that differs between two sets of limits: [{what, now, after}] (None where unset), and,
    where an unset limit is held by the daemon's default, that number too (now_default, after_default): a limit
    removed from the signed limits isn't gone, the default takes over, and the owner sees which number (round 6
    stranger M3)."""
    out = _caps_changes(now, after, path)
    for c in out:
        dflt = L.DEFAULTS.get(c["what"])
        if dflt is None and c["what"].startswith("jobs.") and c["what"].rsplit(".", 1)[-1] in L.LEARNING:
            dflt = L.LEARNING[c["what"].rsplit(".", 1)[-1]]
        if dflt is None and c["what"].startswith("tools.limits."):
            dflt = T.LIMITS.get(c["what"][len("tools.limits."):])           # round 8 stranger M2
        if dflt is not None:
            if c["now"] is None:
                c["now_default"] = dflt
            if c["after"] is None:
                c["after_default"] = dflt
    return out


def _caps_changes(now, after, path=""):
    out = []
    for k in sorted(set(now) | set(after)):
        a, b = now.get(k), after.get(k)
        name = path + k
        if isinstance(a, dict) or isinstance(b, dict):
            inner = _caps_changes(a if isinstance(a, dict) else {}, b if isinstance(b, dict) else {}, name + ".")
            out += inner
            # a block added or removed with nothing in it (standby: {}) turns a feature on or off with no number
            # changing, and a number swapped for a block (or back) is a change of its own: both are named, so the
            # page never says "nothing changes" over a signature that changes something (round 23 generalist M1)
            if a != b and (not inner or not isinstance(a, (dict, type(None))) or not isinstance(b, (dict, type(None)))):
                out.append({"what": name, "now": a, "after": b})
        elif a != b:
            out.append({"what": name, "now": a, "after": b})
    return out


def A_hash(data):
    d = data.get("decision") if isinstance(data, dict) else None
    if isinstance(d, dict):
        from trigpoint_disc import approval as A
        try:
            return A.decision_hash(d).hex()
        except Exception:
            return None
    return data.get("decision") if isinstance(data, dict) and isinstance(data.get("decision"), str) else None
