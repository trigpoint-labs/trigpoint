# SPDX-License-Identifier: Apache-2.0
"""PREREG D13 and D14 in the format: owner decisions approved in three kinds, and key roles split.

D13: every owner decision is a row holding a decision object and an approval (ed25519, es256 or webauthn-es256) by a
key the roles in force authorise; the checker recomputes H, checks the approval, checks that the decision says what
the row does, its times and that its nonce is used once in the disc. D14: a roles statement in the lock log names the
log key, the owners and the approvers; the log key signs the manifest and cannot approve; the writer has no path from
a key it holds for another role to an approval.
"""
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from trigpoint_disc import approval as A
from trigpoint_disc import check as checker
from trigpoint_disc import ed25519, fmt, jcs, note, p256_sign, place
from trigpoint_disc import roles as R

from . import fixture as F
from .helpers import DiscCase, approve

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DISC = "example-disc"


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


EX = _load("make_example_agent", "tools/make_example_agent.py")


def cited(rep):
    return {f.must for f in rep.failures}


def run_bin(name, *args, cwd=None, stdin=None):
    return subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", name)] + list(args), cwd=cwd,
                          input=stdin, capture_output=True, timeout=300)


def snapshot(d):
    out = {}
    for top, _, files in os.walk(d):
        for f in files:
            p = os.path.join(top, f)
            out[os.path.relpath(p, d)] = F._rb(p)
    return out


class RolesCase(DiscCase):
    record_rows = 12
    every = 6
    T = F.t(10 ** 9)

    def lock_rows(self, d):
        return place.Place(d).rows("lock")

    def edit_and_check(self, fn, log="lock", **kw):
        """Edit a copy's log rows with fn, repair the chain, sign the log's checkpoint again with the log key and
        the manifest with it: what the daemon alone can do."""
        d = self.copy()
        self.edit_log(d, log, fn, repair_chain=True)
        self.relog_checkpoints(d, log)
        return self.resign_check(d, **kw)


class DecisionObject(RolesCase):
    def test_h_is_sha256_of_the_jcs_bytes(self):
        """D13: one decision object, one hash: H is SHA-256 of the decision's JCS bytes, and the approval in the
        disc is checked against the H the checker recomputes.
        MUST: APR-1, APR-10"""
        row = self.lock_rows(self.base)[1]
        d = row["data"]["decision"]
        self.assertEqual(A.decision_hash(d), hashlib.sha256(jcs.dumps(d)).digest())
        self.assertEqual(sorted(d), sorted(["v", "agent", "item", "action", "target", "before_sha256",
                                            "after_sha256", "diff_sha256", "after_row", "issued_at", "expires_at",
                                            "nonce"]))
        # any change to the decision changes H, and the approval then fails
        rep = self.edit_and_check(lambda rows: [r if i != 1 else dict(r, data=dict(
            r["data"], decision=dict(r["data"]["decision"], expires_at=F.t(10 ** 10)))) for i, r in enumerate(rows)])
        self.assertIn("APR-3", cited(rep))

    def test_agent_binds_the_disc(self):
        """D13: the decision's agent is the digest of the JCS bytes of the disc's first roles statement, so a
        decision made for one disc fails on another: the same approved row, copied into another disc, fails APR-11.
        MUST: APR-11"""
        p = place.Place(self.base)
        self.assertEqual(p.agent(), fmt.digest(jcs.dumps(R.statement(p.roles_rows()[0]["data"]))))
        other = os.path.join(self.tmp, "other-disc")
        if not os.path.exists(other):
            F.build(other, disc="other-disc", record_rows=6, every=6)
        theirs = [r for r in place.Place(other).rows("lock") if r["type"] == "change"
                  and r["data"]["target"] == "caps"][0]["data"]
        d = self.copy()
        q = place.Place(d)
        cur = q.caps_state()

        def put(rows):
            row = {"data": dict(theirs), "prev": "", "seq": 0, "time": self.T, "type": "change"}
            self.assertEqual(theirs["from"], None)
            row["data"] = dict(theirs, **{"from": cur})        # its from made to fit: its agent still another disc's
            return rows + [row]
        self.edit_log(d, "lock", put, repair_chain=True)
        self.relog_checkpoints(d, "lock")
        rep = self.resign_check(d)
        self.assertFails(rep, "APR-11", text="for another disc")

    def test_decision_must_say_what_the_row_does(self):
        """D13: target, before, after and diff digests are each checked against the row the decision authorises.
        MUST: APR-12"""
        for field, value in (("target", "paper:other.md"), ("before_sha256", fmt.digest(b"x")),
                             ("after_sha256", fmt.digest(b"y")), ("diff_sha256", fmt.digest(b"z")),
                             ("item", "roles"), ("action", "decline")):
            with self.subTest(field=field):
                def edit(rows):
                    r = rows[-1]
                    self.assertEqual(r["type"], "change")
                    data = R.statement(r["data"])
                    good = approve("change", data, r["time"], agent=self.agent)
                    bad = dict(good["decision"], **{field: value})
                    key = R.LocalKey("ed25519", F.OWNER)
                    r["data"] = dict(data, decision=bad, approval=key.approve(A.decision_hash(bad)))
                    return rows
                rep = self.edit_and_check(edit)
                self.assertFails(rep, "APR-12", text=field)
        # the diff digest binds every other field of the row, its note among them
        def note_changed(rows):
            r = [x for x in rows if x["type"] == "change" and "growth" in x["data"]][0]
            r["data"]["note"] = "a note the approver never saw"
            return rows
        self.assertFails(self.edit_and_check(note_changed), "APR-12", text="diff_sha256")

    def test_times(self):
        """D13: issued_at is before expires_at; and the row that records a decision is not later, by the writer's
        clock, than its expiry. The writer refuses an expired decision, as the checker does.
        MUST: APR-13"""
        def edit(rows, issued, expires):
            r = rows[-1]
            data = R.statement(r["data"])
            key = R.LocalKey("ed25519", F.OWNER)
            d = R.make_decision(R.expected("change", data, after_row=r["prev"]), self.agent, issued, expires, key=key)
            r["data"] = dict(data, decision=d, approval=key.approve(A.decision_hash(d)))
            return rows
        last = self.lock_rows(self.base)[-1]["time"]
        rep = self.edit_and_check(lambda rows: edit(rows, last, last))
        self.assertFails(rep, "APR-13", text="not before")
        rep = self.edit_and_check(lambda rows: edit(rows, F.t(-10 ** 9), F.t(-10 ** 9 + 1000)))
        self.assertFails(rep, "APR-13", text="expired")
        # the writer: a decision made elsewhere that has expired is refused, nothing written
        d = self.copy()
        p = place.Place(d)
        try:
            p.change_caps({"hosts": 9}, R.Propose(F.t(0), F.t(1000), "a-nonce-of-sixteen"), self.T)
        except place.Proposed as e:
            dec = e.decision
        given = R.Given(dec, R.LocalKey("ed25519", F.OWNER).approve(A.decision_hash(dec)))
        before = snapshot(d)
        with self.assertRaises(place.DiscError) as cm:
            p.change_caps({"hosts": 9}, given, self.T)
        self.assertIn("APR-13", str(cm.exception))
        self.assertEqual(snapshot(d), before)

    def test_each_decision_is_used_once(self):
        """D13: no nonce is used twice in a disc. An approved change written again later, word for word, where its
        from fits again (a change A to B, B back to A, then the first again): before approvals, an owner statement
        could be replayed so; now its nonce repeats and it fails. The writer refuses the repeat.
        MUST: APR-14"""
        d = self.copy()
        p = place.Place(d)
        p.change_caps({"hosts": 5}, F.OWNER, F.t(10 ** 9))
        first = p.rows("lock")[-1]["data"]
        p.change_caps(F.CAPS, F.OWNER, F.t(10 ** 9 + 1))
        with self.assertRaises(place.DiscError) as cm:
            p.change_caps({"hosts": 5}, R.Given(first["decision"], first["approval"]), F.t(10 ** 9 + 2))
        self.assertRegex(str(cm.exception), "APR-1[24]")      # its place was taken (after_row) and its nonce used
        with self.assertRaises(place.DiscError) as cm:          # a new decision for this place, with that nonce
            p.change_caps({"hosts": 5}, R.Propose(F.t(10 ** 9 + 2), F.t(10 ** 9 + 3), first["decision"]["nonce"]),
                          F.t(10 ** 9 + 2))
        self.assertIn("APR-14", str(cm.exception))
        p._append("lock", [("change", first, F.t(10 ** 9 + 2))])
        F._wb(os.path.join(d, "lock", "caps.json"), jcs.dumps({"hosts": 5}))
        F.holder(d).checkpoint(F.LOG)
        rep = self.resign_check(d)
        self.assertFails(rep, "APR-14", text="used before")
        # across logs too: a growth decision whose nonce a lock row used
        d = self.copy()

        def reuse(rows):
            lock_nonce = self.lock_rows(self.base)[1]["data"]["decision"]["nonce"]
            r = [x for x in rows if x["type"] == "decline"][0]
            data = R.statement(r["data"])
            key = R.LocalKey("ed25519", F.OWNER)
            dec = R.make_decision(R.expected("decline", data, proposal_target="caps", after_row=r["prev"]),
                                  self.agent, r["time"], R.later(r["time"], 10), nonce=lock_nonce, reason="no",
                                  line="", lock_row=r["data"]["decision"]["lock_row"])
            r["data"] = dict(data, decision=dec, approval=key.approve(A.decision_hash(dec)))
            return rows
        self.assertFails(self.edit_and_check(reuse, log="growth"), "APR-14")

    def test_decline_holds_reason_and_line(self):
        """D13: a decline uses the same object, with action decline, and adds reason and line; an accept holds
        neither.
        MUST: APR-10, GROW-3"""
        r = [x for x in place.Place(self.base).rows("growth") if x["type"] == "decline"][0]
        dec = r["data"]["decision"]
        self.assertEqual((dec["action"], dec["item"]), ("decline", "proposal:more-spend"))
        self.assertIn("reason", dec)
        self.assertIn("line", dec)
        acc = [x for x in place.Place(self.base).rows("growth") if x["type"] == "accept"][0]["data"]["decision"]
        self.assertEqual(acc["action"], "approve")
        self.assertNotIn("reason", acc)

        def drop(rows):
            r = [x for x in rows if x["type"] == "decline"][0]
            data = R.statement(r["data"])
            key = R.LocalKey("ed25519", F.OWNER)
            dec = R.make_decision(R.expected("decline", data, proposal_target="caps", after_row=r["prev"]),
                                  self.agent, r["time"], R.later(r["time"], 10), key=key, reason="x", line="",
                                  lock_row=r["data"]["decision"]["lock_row"])
            dec.pop("line")
            r["data"] = dict(data, decision=dec, approval=key.approve(A.decision_hash(dec)))
            return rows
        self.assertFails(self.edit_and_check(drop, log="growth"), "APR-10", text="reason and line")


class ThreeKinds(unittest.TestCase):
    """D13: the example agent's disc holds approvals of all three kinds, each checked; a tampered one of each fails,
    naming its check."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tp-kinds-")
        cls.place = os.path.join(cls.tmp, "ex")
        EX.build_place(cls.place, cls.tmp)
        cls.rows = {log: place.Place(cls.place).rows(log) for log in ("lock", "growth")}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def check(self, path, **kw):
        return checker.check(*checker.read_place(path), **kw)

    def damaged(self, log, pick, fn):
        d = os.path.join(self.tmp, "d")
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(self.place, d)
        path = os.path.join(d, "logs", log + ".jsonl")
        rows = [jcs.loads(x) for x in F._rb(path).split(b"\n") if x]
        i = next(i for i, r in enumerate(rows) if pick(r))
        fn(rows[i]["data"])
        prev = fmt.GENESIS
        for j, r in enumerate(rows):
            r["seq"], r["prev"] = j, prev
            prev = fmt.digest(jcs.dumps(r))
        F._wb(path, b"".join(jcs.dumps(r) + b"\n" for r in rows))
        shutil.rmtree(os.path.join(d, "witness", log))
        p = F.holder(d)
        p.checkpoint(EX.LOG, logs=[log])
        p.sign(EX.LOG)
        return self.check(d)

    def test_all_three_kinds_recorded_and_checked(self):
        """MUST: APR-3, APR-6, APR-8, APR-15"""
        kinds = {r["data"]["approval"]["kind"] for log in self.rows for r in self.rows[log]
                 if isinstance(r["data"].get("approval"), dict)}
        self.assertEqual(kinds, {"ed25519", "es256", "webauthn-es256"})
        rep = self.check(self.place)
        self.assertEqual(rep.failures, [])
        lines = "\n".join(rep.keys)
        for kind in ("ed25519", "es256", "webauthn-es256"):
            self.assertIn("the key %s:sha256:" % kind, lines)    # <kind>:sha256:<hex>, the form --owner takes

    def flip(self, field):
        def fn(data):
            raw = bytearray(note.b64decode(data["approval"][field]))
            raw[-1] ^= 1
            data["approval"][field] = note.b64encode(bytes(raw))
        return fn

    def test_a_tampered_approval_of_each_kind_fails(self):
        """MUST: APR-3, APR-5, APR-6, APR-8"""
        for kind, log, field, must in (("ed25519", "lock", "sig", "APR-3"), ("es256", "lock", "sig", "APR-6"),
                                       ("webauthn-es256", "growth", "sig", "APR-8"),
                                       ("webauthn-es256", "growth", "authenticator_data", "APR-8"),
                                       ("webauthn-es256", "growth", "client_data_json", "APR-8")):
            with self.subTest(kind=kind, field=field):
                rep = self.damaged(log, lambda r, k=kind: isinstance(r["data"].get("approval"), dict)
                                   and r["data"]["approval"]["kind"] == k, self.flip(field))
                self.assertIn(must, cited(rep), [str(f) for f in rep.failures])

    def test_webauthn_tamper_set_in_the_disc(self):
        """D13's WebAuthn tamper set, as approvals recorded in a disc: UV clear, UP clear, wrong origin, wrong RP ID,
        wrong challenge, type webauthn.create, a signature over other bytes, another credential, a key whose
        fingerprint is not the registered one. Each fails, with its own reason.
        MUST: APR-8, APR-9, APR-15"""
        acc = [r for r in self.rows["growth"] if r["type"] == "accept"][0]["data"]
        h = A.decision_hash(acc["decision"])
        other = int.from_bytes(hashlib.sha256(b"another passkey").digest(), "big") % (p256_sign._n - 1) + 1

        def made(**kw):
            def fn(data):
                data["approval"] = kw.pop("whole", None) or EX.synthetic_assertion(EX.PASSKEY, h, **kw)
            return fn

        def cdj(change):
            cd = {"type": "webauthn.get", "challenge": A.b64url(h), "origin": EX.ORIGIN, "crossOrigin": False}
            cd.update(change)
            return note.b64encode(json.dumps(cd, separators=(",", ":")).encode())

        def resigned(data, field, value):
            """Change one field of the assertion and sign it again with the registered key, so only the check of
            that field can catch it."""
            a = EX.synthetic_assertion(EX.PASSKEY, h)
            a[field] = value
            ad, c = note.b64decode(a["authenticator_data"]), note.b64decode(a["client_data_json"])
            a["sig"] = note.b64encode(p256_sign.sign(EX.PASSKEY, ad + hashlib.sha256(c).digest()))
            data["approval"] = a

        cases = {
            "uv": (made(flags=0x01), "APR-9", "(uv)"),
            "up": (made(flags=0x04), "APR-9", "(up)"),
            "origin": (lambda d: resigned(d, "client_data_json", cdj({"origin": "https://elsewhere.invalid"})),
                       "APR-8", "(origin)"),
            "rp-id": (made(rp_id="elsewhere.invalid"), "APR-8", "(rp-id-hash)"),
            "challenge": (made(), None, None),
            "type": (lambda d: resigned(d, "client_data_json", cdj({"type": "webauthn.create"})), "APR-8", "(type)"),
            "other bytes": (None, "APR-8", "(assertion-signature)"),
            "credential": (made(credential_id=b"another credential"), "APR-8", "(credential)"),
            "fingerprint": (None, "APR-15", "do not authorise"),
        }
        wrong_h = hashlib.sha256(b"another decision").digest()
        cases["challenge"] = (lambda d: d.update(approval=EX.synthetic_assertion(EX.PASSKEY, wrong_h)), "APR-8",
                              "(challenge)")

        def other_bytes(d):
            a = EX.synthetic_assertion(EX.PASSKEY, h)
            a["sig"] = note.b64encode(p256_sign.sign(EX.PASSKEY, b"other bytes"))
            d["approval"] = a
        cases["other bytes"] = (other_bytes, "APR-8", "(assertion-signature)")

        def other_key(d):
            d["approval"] = EX.synthetic_assertion(other, h)             # its fingerprint names no registered key
        cases["fingerprint"] = (other_key, "APR-15", "do not authorise")
        reasons = set()
        for name, (fn, must, text) in cases.items():
            with self.subTest(case=name):
                rep = self.damaged("growth", lambda r: r["type"] == "accept", fn)
                hits = [f for f in rep.failures if f.must == must and text in f.msg]
                self.assertTrue(hits, [str(f) for f in rep.failures])
                reasons.add(text)
        self.assertEqual(len(reasons), 9)                  # nine cases, nine reasons


class RolesStatement(RolesCase):
    def test_the_first_roles_statement(self):
        """D14: the lock log begins with a roles statement naming the log key, the owners and the approvers, each a
        key entry with its kind and fingerprint, approved by one of its own owners: the disc's root of authority.
        MUST: ROLE-1, ROLE-2, ROLE-3, ROLE-5"""
        rows = self.lock_rows(self.base)
        self.assertEqual(rows[0]["type"], "roles")
        st = R.statement(rows[0]["data"])
        self.assertEqual(sorted(st), ["approvers", "disc", "genesis_nonce", "log", "owners", "profile", "seq"])
        self.assertEqual((st["disc"], st["profile"], st["seq"]), (DISC, "agent", 0))
        for e in [st["log"]] + st["owners"] + st["approvers"]:
            self.assertEqual(e["fingerprint"], A.fingerprint(e["kind"], note.b64decode(e["public"])))
        self.assertEqual(rows[0]["data"]["approval"]["key"], st["owners"][0]["fingerprint"])
        # lock row 0 not a roles statement: fails
        rep = self.edit_and_check(lambda rows: rows[1:])
        self.assertFails(rep, "ROLE-3", text="begins with")
        # approved by a key that is not one of its own owners
        def stranger(rows):
            rows[0]["data"] = approve("roles", rows[0]["data"], rows[0]["time"], seed=F.OTHER,
                                      agent=R.agent_of(rows[0]["data"]))
            return rows
        self.assertFails(self.edit_and_check(stranger), "APR-15", text="do not authorise")
        # its seq
        def edit(rows):
            data = dict(R.statement(rows[0]["data"]), seq=1)
            rows[0]["data"] = approve("roles", data, rows[0]["time"], agent=R.agent_of(data))
            return rows
        self.assertFails(self.edit_and_check(edit), "ROLE-3", text="seq")
        # its disc and profile are the manifest's: the log key alone cannot change either
        self.assertFails(self.manifest_check(lambda m: m.update(profile="sealed-run", sealed_run={})), "ROLE-3",
                         text="profile")
        ents = F.entries_of(self.export)
        m = jcs.loads(ents[0][1])
        m["disc"] = "another-disc"
        mb = jcs.dumps(m)
        sig = note.sign_note(fmt.manifest_sig_text("another-disc", mb), [note.Signer(fmt.manifest_key_name(
            "another-disc"), F.LOG)])
        rep = F.run_check(F.repack([("manifest.json", mb), ("manifest.sig", sig)] + ents[2:], self.export))
        self.assertFails(rep, "ROLE-3", text="names the disc")

    def test_log_key_never_approves_and_lists_are_not_empty(self):
        """D14: a roles statement whose log key is also an owner or an approver fails; one that names no owner, or
        no approver, fails. The writer refuses each.
        MUST: ROLE-4"""
        log = R.Key("ed25519", ed25519.public_key(F.LOG)).entry()
        me = R.Key("ed25519", ed25519.public_key(F.OWNER)).entry()
        for name, change, text in (("log key an approver", {"approvers": [me, log]}, "log key among its approvers"),
                                   ("log key an owner", {"owners": [me, log]}, "log key among its owners"),
                                   ("no owner", {"owners": []}, "no owner"),
                                   ("no approver", {"approvers": []}, "no approver"),
                                   ("a key twice", {"approvers": [me, me]}, "twice")):
            with self.subTest(name):
                def edit(rows, change=change):
                    data = dict(R.statement(rows[0]["data"]), **change)
                    rows[0]["data"] = approve("roles", data, rows[0]["time"], agent=R.agent_of(data))
                    return rows
                self.assertFails(self.edit_and_check(edit), "ROLE-4", text=text)
        p = place.Place(self.copy())
        cur = p.roles_in_force()
        logk = cur["log"]
        for owners, approvers in (([logk], list(cur["approvers"].values())),
                                  (list(cur["owners"].values()), [logk]), ([], list(cur["approvers"].values())),
                                  (list(cur["owners"].values()), [])):
            with self.assertRaises(place.DiscError) as cm:
                p.change_roles(logk, owners, approvers, F.OWNER, self.T)
            self.assertIn("ROLE-4", str(cm.exception))
        with self.assertRaises(place.DiscError):
            place.Place.create(os.path.join(self.tmp, "same-key"), "x", F.LOG, F.LOG, F.PAPERS, F.CAPS,
                               F.REFLECTION, F.HARNESS, F.BRAIN, F.t(0))

    def test_a_later_roles_statement(self):
        """D14: each later roles statement is approved by an owner of the one in force before it; an approver who
        is not an owner, or a key the new statement adds, cannot approve it. Its changes are in force from its row:
        an approver it removes can no longer approve, one it adds can.
        MUST: ROLE-5, ROLE-6, APR-15"""
        new = int.from_bytes(hashlib.sha256(b"a new approver").digest(), "big") % (p256_sign._n - 1) + 1
        newk = R.Key("es256", p256_sign.public_key(new))
        d = self.copy()
        p = place.Place(d)
        cur = p.roles_in_force()
        owner = list(cur["owners"].values())
        p.change_roles(cur["log"], owner, [newk], F.OWNER, F.t(10 ** 9))      # the owner key is no longer an approver
        with self.assertRaises(place.DiscError) as cm:
            p.change_caps({"hosts": 7}, F.OWNER, F.t(10 ** 9 + 1))
        self.assertIn("APR-15", str(cm.exception))
        p.change_caps({"hosts": 7}, R.LocalKey("es256", new), F.t(10 ** 9 + 1))
        with self.assertRaises(place.DiscError):          # an approver is not an owner: it cannot change the roles
            p.change_roles(cur["log"], owner, [newk] + owner, R.LocalKey("es256", new), F.t(10 ** 9 + 2))
        p.checkpoint(F.LOG)
        rep = self.resign_check(d)
        self.assertClean(rep)
        # the same, the second statement approved by the key it adds as an owner: fails
        def by_newcomer(rows):
            i = max(j for j, r in enumerate(rows) if r["type"] == "roles")
            data = dict(R.statement(rows[i]["data"]))
            data["owners"] = data["owners"] + [newk.entry()]
            key = R.LocalKey("es256", new)
            want = R.expected("roles", data, rows[0]["data"], after_row=rows[i]["prev"])
            dec = R.make_decision(want, self.agent, rows[i]["time"], R.later(rows[i]["time"], 10), key=key,
                                  growth_row=rows[i]["data"]["decision"]["growth_row"])
            rows[i]["data"] = dict(data, decision=dec, approval=key.approve(A.decision_hash(dec)))
            return rows
        self.edit_log(d, "lock", by_newcomer, repair_chain=True)
        self.relog_checkpoints(d, "lock")
        self.assertFails(self.resign_check(d), "APR-15", text="do not authorise")

    def test_growth_decisions_take_the_roles_at_their_lock_row(self):
        """A growth decision is judged against the roles in force at the lock row its decision's lock_row names, not
        by any clock: one whose lock_row names no lock row has no roles in force, and fails.
        MUST: ROLE-6"""
        def nowhere(rows):
            r = [x for x in rows if x["type"] == "decline"][-1]
            data = R.statement(r["data"])
            key = R.LocalKey("ed25519", F.OWNER)
            dec = R.make_decision(R.expected("decline", data, proposal_target="caps", after_row=r["prev"]),
                                  self.agent, r["time"], R.later(r["time"], 10), key=key, reason="x", line="",
                                  lock_row=fmt.digest(b"no lock row"))
            r["data"] = dict(data, decision=dec, approval=key.approve(A.decision_hash(dec)))
            return rows
        self.assertFails(self.edit_and_check(nowhere, log="growth"), "ROLE-6", text="names no row of the lock log")


class LogKeySignsTheManifest(RolesCase):
    def test_manifest_sig_is_the_log_keys(self):
        """D14: the log key signs the manifest, under the key name trigpoint/D/manifest; a manifest signed by the
        owner key fails; keys.log must be the log key the roles in force name.
        MUST: MSIG-2, KEY-1, ROLE-7"""
        text, sigs = note.parse_note(F.entries_of(self.export)[1][1])
        self.assertEqual([s.name for s in sigs], [fmt.manifest_key_name(DISC)])
        self.assertTrue(fmt.manifest_verifier(DISC, ed25519.public_key(F.LOG)).check(text, sigs[0].sig))
        ents = F.entries_of(self.export)
        sig = note.sign_note(fmt.manifest_sig_text(DISC, ents[0][1]), [note.Signer(fmt.manifest_key_name(DISC),
                                                                                    F.OWNER)])
        self.assertFails(F.run_check(F.repack([ents[0], ("manifest.sig", sig)] + ents[2:], self.export)), "MSIG-2")
        other = note.b64encode(ed25519.public_key(F.OTHER))
        rep = F.run_check(F.resign_manifest(self.export, lambda m: m["keys"].update(log=other), F.OTHER))
        self.assertFails(rep, "ROLE-7")
        self.assertFails(self.manifest_check(lambda m: m["keys"].update(owner=other)), "KEY-1")

    def test_a_new_log_key(self):
        """A roles statement that names a new log key: the writer signs every checkpoint again with it, the old key
        can sign nothing more, and the disc passes; a --known checkpoint by the old key is diverged (VER-3), as a
        re-keyed disc always was.
        MUST: ROLE-7, WIT-2"""
        d = self.copy()
        p = place.Place(d)
        old_cp = p.read(fmt.checkpoint_path("record", p.checkpoint_sizes("record")[-1]))
        cur = p.roles_in_force()
        newlog = F.test_seed("roles new log key")
        p.change_roles(R.Key("ed25519", ed25519.public_key(newlog)), list(cur["owners"].values()),
                       list(cur["approvers"].values()), F.OWNER, self.T)
        former = ed25519.public_key(F.LOG)                # the key the change replaced: ROLE-7 (round 13)
        with self.assertRaises(place.DiscError):
            p.checkpoint(F.LOG)
        with self.assertRaises(place.DiscError):
            p.checkpoint(F.LOG, former_log_key=former)
        p.checkpoint(newlog, former_log_key=former)
        with self.assertRaises(place.DiscError):
            p.sign(F.LOG, former_log_key=former)
        p.sign(newlog, former_log_key=former)
        rep = checker.check(*checker.read_place(d))
        self.assertClean(rep)
        rep = checker.check(*checker.read_place(d), known=[old_cp])
        self.assertEqual(rep.result, "diverged")


class Pins(RolesCase):
    def es256_disc(self, root_kind="es256"):
        """A disc whose first roles statement an es256 key (or a webauthn-es256 passkey, recorded as given)
        approved."""
        d = self.fresh()
        priv = int.from_bytes(hashlib.sha256(b"pin root").digest(), "big") % (p256_sign._n - 1) + 1
        if root_kind == "es256":
            place.Place.create(d, DISC, R.LocalKey("es256", priv), F.LOG, F.PAPERS, F.CAPS, F.REFLECTION, F.HARNESS,
                               F.BRAIN, F.t(0))
            return d, R.Key("es256", p256_sign.public_key(priv))
        return d, None

    def test_owner_pin_in_any_kind(self):
        """D14: --owner pins the key that approved the first roles statement, in any kind: es256 by its literal
        form or its fingerprint, Ed25519 as before; another key is diverged.
        MUST: VER-2, VER-7"""
        d, key = self.es256_disc()
        lit = "es256:" + note.b64encode(key.public)
        for pin in (lit, "es256:" + key.fingerprint):
            with self.subTest(pin=pin):
                self.assertTrue(checker.key_form(pin))
                rep = checker.check(*checker.read_place(d), owner=pin)
                self.assertEqual((rep.result, rep.diverged), ("consistent-unwitnessed", []))
        for pin in ("webauthn-es256:" + note.b64encode(key.public),
                    note.b64encode(ed25519.public_key(F.OWNER)), "es256:" + fmt.digest(b"x")):
            with self.subTest(pin=pin):
                rep = checker.check(*checker.read_place(d), owner=pin)
                self.assertEqual(rep.result, "diverged")
                self.assertTrue(any("[VER-2]" in x for x in rep.diverged))
        # the key-form rule for the new forms: a planted file under the literal's name is never read
        work = tempfile.mkdtemp(prefix="tp-pin-")
        self.addCleanup(shutil.rmtree, work, True)
        r = run_bin("trigpoint-verify", d, "--owner", lit, cwd=work)
        self.assertEqual(r.returncode, 0, r.stdout[-400:])
        F._wt(os.path.join(work, "es256:" + "A" * 88), "nonsense")
        r = run_bin("trigpoint-verify", d, "--owner", "es256:" + "A" * 87 + "=", cwd=work)
        self.assertEqual(r.returncode, 2)                  # in key form, not a P-256 key: refused as a key
        for bad in ("es256:AAAA", "webauthn-es256:" + note.b64encode(b"\x04" + b"\x00" * 64)):
            with self.assertRaises(checker.UsageError):
                checker.Pins(owner=bad)

    def test_a_webauthn_root(self):
        """A first roles statement approved by a passkey (webauthn-es256, recorded as given): the pin in
        webauthn-es256 form matches it.
        MUST: VER-2, ROLE-5"""
        priv = int.from_bytes(hashlib.sha256(b"root passkey").digest(), "big") % (p256_sign._n - 1) + 1
        root = R.Key("webauthn-es256", p256_sign.public_key(priv), b"root-cred", EX.RP_ID, EX.ORIGIN)
        d = self.copy()
        rows = place.Place(d).rows("lock")
        data = dict(R.statement(rows[0]["data"]), owners=[root.entry()])
        agent = R.agent_of(data)
        dec = R.make_decision(R.expected("roles", data, after_row=fmt.GENESIS), agent, rows[0]["time"],
                              R.later(rows[0]["time"], 10), nonce="root-passkey-nonce-1", growth_row=fmt.GENESIS)
        appr = EX.synthetic_assertion(priv, A.decision_hash(dec), credential_id=b"root-cred")
        # every later decision carries the old agent value: rebuild the disc from this root instead
        d2 = self.fresh()
        os.makedirs(os.path.join(d2, "logs"))
        for log in fmt.STANDARD_LOGS:
            F._wb(os.path.join(d2, fmt.log_path(log)), b"")
        p = F.holder(d2)
        p.settings = {"disc": DISC, "profile": "agent", "log": note.b64encode(ed25519.public_key(F.LOG)),
                      "reflection": None, "witnesses": None}
        me = R.Key("ed25519", ed25519.public_key(F.OWNER))
        p.change_roles(R.Key("ed25519", ed25519.public_key(F.LOG)), [root], [me], R.Given(dec, appr),
                       rows[0]["time"], genesis_nonce=data["genesis_nonce"])
        self.assertEqual(p.agent(), agent)
        for name in sorted(F.PAPERS):
            p.change_paper(name, F.PAPERS[name], F.OWNER, F.t(0))
        p.change_caps(F.CAPS, F.OWNER, F.t(0))
        p.change_reflection(F.REFLECTION, F.OWNER, F.t(0))
        p.seal(F.HARNESS, F.BRAIN, F.t(0))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        rep = checker.check(*checker.read_place(d2), owner="webauthn-es256:" + note.b64encode(root.public))
        self.assertEqual((rep.failures, rep.result), ([], "consistent-unwitnessed"))
        rep = checker.check(*checker.read_place(d2), owner="es256:" + note.b64encode(root.public))
        self.assertEqual(rep.result, "diverged")          # the same point, but the root approved as a passkey


class NoPathToAnApproval(RolesCase):
    """D14: no command signs an approval on another key's behalf; the tools have no path from the log key, or any
    key they hold for another role, to an approval; a decision from elsewhere is recorded as the approval it is."""

    def test_the_writer_refuses_what_it_would_have_to_make(self):
        """The writer refuses a decision with no approval, one by the log key, one by a key the roles in force do not
        authorise, and an approval made elsewhere by such a key; each writes nothing. MUST: APR-16, APR-15"""
        d = self.copy()
        before = snapshot(d)
        p = place.Place(d)
        nobody = R.Key("ed25519", ed25519.public_key(F.OTHER))
        for what, src, rule in (("no approval", None, "APR-15"), ("the log key", F.LOG, "APR-16"),
                                ("a stranger's key", F.OTHER, "APR-15")):
            with self.subTest(what):
                with self.assertRaises(place.DiscError) as cm:
                    p.change_caps({"hosts": 11}, src, self.T)
                self.assertIn(rule, str(cm.exception))
        try:
            p.change_caps({"hosts": 11}, R.Propose(self.T, F.t(10 ** 9 + 60000), "made-elsewhere-01"), self.T)
        except place.Proposed as e:
            dec = e.decision
        for what, appr in (("by the log key", R.LocalKey("ed25519", F.LOG).approve(A.decision_hash(dec))),
                           ("by a stranger", R.LocalKey("ed25519", F.OTHER).approve(A.decision_hash(dec))),
                           ("missing", {}),
                           ("over another decision", R.LocalKey("ed25519", F.OWNER).approve(b"\0" * 32))):
            with self.subTest(what):
                with self.assertRaises(place.DiscError) as cm:
                    p.change_caps({"hosts": 11}, R.Given(dec, appr), self.T)
                self.assertTrue("APR-15" in str(cm.exception) or "APR-3" in str(cm.exception), str(cm.exception))
        self.assertEqual(snapshot(d), before)
        self.assertNotIn(nobody.id, p.roles_in_force()["approvers"])

    def test_a_given_approval_is_recorded_exactly_as_given(self):
        """MUST: APR-16"""
        d = self.copy()
        p = place.Place(d)
        try:
            p.change_caps({"hosts": 12}, R.Propose(self.T, F.t(10 ** 9 + 60000), "made-elsewhere-02"), self.T)
        except place.Proposed as e:
            dec = e.decision
        appr = R.LocalKey("ed25519", F.OWNER).approve(A.decision_hash(dec))
        p.change_caps({"hosts": 12}, R.Given(json.loads(json.dumps(dec)), dict(appr)), self.T)
        row = p.rows("lock")[-1]["data"]
        self.assertEqual((row["decision"], row["approval"]), (dec, appr))

    def test_no_command_accepts_a_log_key_for_an_approval(self):
        """Every command that records a decision, given the log key's file as --owner-key, refuses (exit 1, naming
        APR-16) and writes nothing; an approval file made with the log key (approve refuses one named as a log
        key; one made by hand) is refused too; init with the log key as the owner key is refused.
        MUST: APR-16, ROLE-4"""
        work = tempfile.mkdtemp(prefix="tp-nolog-")
        self.addCleanup(shutil.rmtree, work, True)
        keys = os.path.join(work, "keys")
        r = run_bin("trigpoint-disc", "keygen", keys, "--disc", "nolog")
        self.assertEqual(r.returncode, 0, r.stderr)
        okey, lkey = os.path.join(keys, "owner.key"), os.path.join(keys, "log.key")
        files = {}
        for name, data in (("p.md", b"# P\n"), ("p2.md", b"# P2\n"), ("caps.json", b'{"a":1}'),
                           ("caps2.json", b'{"a":2}'), ("refl.json", jcs.dumps(F.REFLECTION)),
                           ("refl2.json", jcs.dumps(dict(F.REFLECTION, min_gap_s=7200))), ("t", b"text\n")):
            files[name] = os.path.join(work, name)
            F._wb(files[name], data)
        pl = os.path.join(work, "place")
        h = "h=" + fmt.digest(b"h")
        r = run_bin("trigpoint-disc", "init", pl, "--disc", "nolog", "--owner-key", lkey, "--log-key", lkey,
                    "--paper", "p.md=" + files["p.md"], "--caps", files["caps.json"], "--reflection",
                    files["refl.json"], "--harness", h, "--brain", h)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(b"ROLE-4", r.stderr)
        self.assertFalse(os.path.exists(pl))
        for args in (["init", pl, "--disc", "nolog", "--owner-key", okey, "--log-key", lkey, "--paper",
                      "p.md=" + files["p.md"], "--caps", files["caps.json"], "--reflection", files["refl.json"],
                      "--harness", h, "--brain", h],
                     ["propose", pl, "--id", "x", "--file", files["t"], "--target", "caps"]):
            r = run_bin("trigpoint-disc", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
        fp = A.fingerprint("ed25519", ed25519.public_key(note.Signer.from_skey(F._rb(okey).decode().strip()).seed))
        commands = (["change", pl, "--paper", "p.md", "--file", files["p2.md"]],
                    ["caps", pl, "--file", files["caps2.json"]],
                    ["reflection", pl, "--file", files["refl2.json"]],
                    ["witnesses", pl, "--witness", F.witness_vkey()],
                    ["roles", pl, "--remove-approver", fp, "--add-approver", "es256:" + note.b64encode(
                        p256_sign.public_key(5))],
                    ["decide", pl, "--id", "x", "--accept"])
        for args in commands:
            with self.subTest(args[0]):
                before = snapshot(work)
                r = run_bin("trigpoint-disc", *(args + ["--owner-key", lkey]))
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn(b"APR-16", r.stderr)
                self.assertEqual(snapshot(work), before)
                # the decision printed, and approved elsewhere with the log key: approve refuses a log key file
                r = run_bin("trigpoint-disc", "decision", *args)
                self.assertEqual(r.returncode, 0, r.stderr)
                F._wb(os.path.join(work, "d.json"), r.stdout)
                r = run_bin("trigpoint-disc", "approve", os.path.join(work, "d.json"), "--key", lkey)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn(b"log key", r.stderr)
                # made by hand with the log key's seed: the recording command refuses it
                obj = json.loads(F._rb(os.path.join(work, "d.json")))
                seed = note.Signer.from_skey(F._rb(lkey).decode().strip()).seed
                obj["approval"] = R.LocalKey("ed25519", seed).approve(A.decision_hash(obj["decision"]))
                F._wb(os.path.join(work, "a.json"), json.dumps(obj).encode())
                before = snapshot(work)
                r = run_bin("trigpoint-disc", *(args + ["--approval", os.path.join(work, "a.json")]))
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn(b"APR-15", r.stderr)
                self.assertEqual(snapshot(work), before)
        # and the owner's own key file, as --log-key, signs nothing
        r = run_bin("trigpoint-disc", "sign", pl, "--log-key", okey)
        self.assertEqual(r.returncode, 1)
        r = run_bin("trigpoint-disc", "checkpoint", pl, "--log-key", okey)
        self.assertEqual(r.returncode, 1)

    def test_no_code_path_makes_an_approval_from_a_log_seed(self):
        """In the package, an approval is made only by roles.LocalKey.approve, and LocalKey is made only from a key
        file the user names as an approver's (--owner-key, approve --key, init --owner-key) or by a test or tool;
        sign, checkpoint and export read the log key with cli._seed, which no approval reads.
        MUST: APR-16"""
        import ast
        pkg = os.path.join(ROOT, "trigpoint_disc")
        makers = []
        for top, _, names in os.walk(pkg):
            for n in names:
                if not n.endswith(".py"):
                    continue
                tree = ast.parse(F._rb(os.path.join(top, n)).decode())
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call):
                        fn = node.func
                        name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", None)
                        if name in ("approve", "LocalKey", "from_file", "from_text"):
                            makers.append((n, name, ast.unparse(node)[:80]))
        seeds = [m for m in makers if "_seed" in m[2] or "log" in m[2].lower()]
        self.assertEqual(seeds, [], makers)


class DecisionCommand(RolesCase):
    def test_decision_prints_the_object_and_h(self):
        """trigpoint-disc decision prints the decision a command would record and its H, writing nothing; signed
        elsewhere (here with an es256 key the roles name) and recorded with --approval, the disc checks clean.
        MUST: APR-1, APR-6, APR-16"""
        work = tempfile.mkdtemp(prefix="tp-dec-")
        self.addCleanup(shutil.rmtree, work, True)
        d = os.path.join(work, "place")
        shutil.copytree(self.base, d)
        priv = int.from_bytes(hashlib.sha256(b"decision command es256").digest(), "big") % (p256_sign._n - 1) + 1
        F._wt(os.path.join(work, "phone.key"), R.es256_key_text(priv))
        p = place.Place(d)
        cur = p.roles_in_force()
        p.change_roles(cur["log"], list(cur["owners"].values()), list(cur["approvers"].values()) +
                       [R.Key("es256", p256_sign.public_key(priv))], F.OWNER, self.T)
        F._wb(os.path.join(work, "caps.json"), b'{"hosts":3}')
        before = snapshot(d)
        r = run_bin("trigpoint-disc", "decision", "caps", d, "--file", os.path.join(work, "caps.json"), "--time",
                    self.T)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(snapshot(d), before)
        out = json.loads(r.stdout)
        self.assertEqual(out["h"], A.decision_hash(out["decision"]).hex())
        self.assertEqual(out["challenge"], A.b64url(bytes.fromhex(out["h"])))
        self.assertEqual(out["decision"]["target"], "caps")
        F._wb(os.path.join(work, "d.json"), r.stdout)
        r = run_bin("trigpoint-disc", "approve", os.path.join(work, "d.json"), "--key", os.path.join(work, "phone.key"),
                    "--out", os.path.join(work, "a.json"))
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run_bin("trigpoint-disc", "caps", d, "--file", os.path.join(work, "caps.json"), "--approval",
                    os.path.join(work, "a.json"), "--time", self.T)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(place.Place(d).rows("lock")[-1]["data"]["approval"]["kind"], "es256")
        p = place.Place(d)
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        self.assertClean(checker.check(*checker.read_place(d)))


if __name__ == "__main__":
    unittest.main()


class RolesAndWitnessCommands(unittest.TestCase):
    """The roles and witnesses commands, from end to end: an owner adds an es256 approver and names a new log key;
    the new approver approves a change; the old log key signs nothing more; the disc passes, pinned to its root;
    a witness's first use refuses a disc whose later roles statement no owner approved."""

    def test_roles_and_witnesses_from_the_command_line(self):
        """MUST: ROLE-5, ROLE-7, PWIT-2, WTN-1"""
        work = tempfile.mkdtemp(prefix="tp-rolescli-")
        self.addCleanup(shutil.rmtree, work, True)

        def ok(*args):
            r = run_bin("trigpoint-disc", *args)
            self.assertEqual(r.returncode, 0, (args[0], r.stderr))
            return r
        keys = os.path.join(work, "keys")
        ok("keygen", keys, "--disc", "roles-cli")
        ok("keygen", "--disc", "roles-cli", "--out", os.path.join(work, "laptop"), "--role", "approver", "--kind",
           "es256")
        ok("keygen", "--disc", "roles-cli", "--out", os.path.join(work, "newlog"), "--role", "log")
        for name, data in (("p.md", b"# P\n"), ("caps.json", b'{"a":1}'), ("caps2.json", b'{"a":2}'),
                           ("refl.json", jcs.dumps(F.REFLECTION))):
            F._wb(os.path.join(work, name), data)
        pl = os.path.join(work, "place")
        okey, lkey = os.path.join(keys, "owner.key"), os.path.join(keys, "log.key")
        h = "h=" + fmt.digest(b"h")
        ok("init", pl, "--disc", "roles-cli", "--owner-key", okey, "--log-key", lkey, "--paper",
           "p.md=" + os.path.join(work, "p.md"), "--caps", os.path.join(work, "caps.json"), "--reflection",
           os.path.join(work, "refl.json"), "--harness", h, "--brain", h)
        ok("roles", pl, "--add-approver", os.path.join(work, "laptop.pub"), "--log",
           os.path.join(work, "newlog.vkey"), "--owner-key", okey)
        # until the new log key has signed a manifest, only checkpoint and sign run, each naming the key the change
        # replaced (ROLE-7, round 13): so the caps and witnesses changes come after the change is finished
        r = run_bin("trigpoint-disc", "caps", pl, "--file", os.path.join(work, "caps2.json"), "--owner-key",
                    os.path.join(work, "laptop.key"))
        self.assertEqual(r.returncode, 1)
        self.assertIn(b"ROLE-7", r.stderr)
        r = run_bin("trigpoint-disc", "checkpoint", pl, "--log-key", lkey)
        self.assertEqual(r.returncode, 1)                 # the old log key signs nothing more
        r = run_bin("trigpoint-disc", "checkpoint", pl, "--log-key", lkey, "--former-log-key", lkey)
        self.assertEqual(r.returncode, 1)
        ok("checkpoint", pl, "--log-key", os.path.join(work, "newlog.key"), "--former-log-key", lkey)
        ok("sign", pl, "--log-key", os.path.join(work, "newlog.key"), "--former-log-key", lkey)
        ok("caps", pl, "--file", os.path.join(work, "caps2.json"), "--owner-key", os.path.join(work, "laptop.key"))
        ok("witnesses", pl, "--witness", F.witness_vkey(), "--owner-key", okey)
        ok("checkpoint", pl, "--log-key", os.path.join(work, "newlog.key"))
        ok("sign", pl, "--log-key", os.path.join(work, "newlog.key"))
        r = run_bin("trigpoint-verify", "--detail", pl, "--owner", os.path.join(keys, "owner.vkey"))
        self.assertEqual(r.returncode, 0, r.stdout[-800:])
        self.assertIn(b"result: consistent-unwitnessed", r.stdout)
        self.assertIn(b"approvals of lock changes: the key es256:sha256:", r.stdout)
        m = jcs.loads(F._rb(os.path.join(pl, "manifest.json")))
        self.assertEqual(m["parts"]["witness"]["witnesses"], [F.witness_vkey()])
        # an approver that is not an owner cannot change the roles
        r = run_bin("trigpoint-disc", "roles", pl, "--remove-approver",
                    "es256:" + A.fingerprint("es256", note.b64decode(F._rb(os.path.join(work, "laptop.pub"))
                                                                      .decode().strip()[6:])),
                    "--owner-key", os.path.join(work, "laptop.key"))
        self.assertEqual(r.returncode, 1)
        self.assertIn(b"APR-15", r.stderr)
        # a witness takes the log key on first use only when every roles statement is approved as ROLE-5 asks
        state = os.path.join(work, "wstate")
        self.assertEqual(run_bin("trigpoint-witness", "init", state).returncode, 0)
        bad = os.path.join(work, "bad")
        shutil.copytree(pl, bad)
        path = os.path.join(bad, "logs", "lock.jsonl")
        rows = [jcs.loads(x) for x in F._rb(path).split(b"\n") if x]
        i = max(j for j, r in enumerate(rows) if r["type"] == "roles")
        self.assertGreater(i, 0)
        stranger = R.LocalKey("ed25519", F.OTHER)
        dec = rows[i]["data"]["decision"]
        rows[i]["data"]["approval"] = stranger.approve(A.decision_hash(dec))
        prev = fmt.GENESIS
        for j, r in enumerate(rows):
            r["seq"], r["prev"] = j, prev
            prev = fmt.digest(jcs.dumps(r))
        F._wb(path, b"".join(jcs.dumps(r) + b"\n" for r in rows))
        shutil.rmtree(os.path.join(bad, "witness", "lock"))
        newlog = note.Signer.from_skey(F._rb(os.path.join(work, "newlog.key")).decode().strip()).seed
        p = F.holder(bad)
        p.checkpoint(newlog, logs=["lock"])
        p.sign(newlog)
        rep = checker.check(*checker.read_place(bad))
        self.assertIn("ROLE-5", cited(rep))
        r = run_bin("trigpoint-witness", "trust", state, "--disc", bad)
        self.assertEqual(r.returncode, 1, r.stderr)       # a refusal by a rule (WTN-1): 1 since round 4
        self.assertIn(b"ROLE-5", r.stderr)
        self.assertEqual(run_bin("trigpoint-witness", "trust", state, "--disc", pl).returncode, 0)
