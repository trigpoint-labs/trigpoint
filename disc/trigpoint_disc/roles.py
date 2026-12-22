# SPDX-License-Identifier: Apache-2.0
"""Key roles and owner decisions as a disc holds them (SPEC.md sections 9.4 and 11): the roles statement and its key
entries, the decision object, and approvals in three kinds. Shared by the checker (check.py) and the writer
(place.py), so the writer refuses what the checker refuses. Standard library only.

    key = parse_key(entry)                     a key entry of a roles statement -> Key (KeyProblem if not one)
    statement(data)                            a row's statement: its data without decision and approval
    expected(row_type, data, ...)              what a decision for that row must say (APR-12)
    decision_problems(decision, ...)           [(identifier, why)] for a decision object (APR-10 to APR-14)
    approval_problem(appr, h, keys)            None, or (identifier, why) for an approval (APR-1 to APR-9, APR-15)
    LocalKey.from_file(path).approve(h)        an approval made on this machine with a key file (writer only)

A decision object is approved by a key named in the roles in force: the approvers for a change and a growth
decision, the owners for a roles statement. Its hash H is SHA-256 of its JCS bytes (approval.decision_hash).
"""
import base64
import hashlib
import hmac
import re

from . import approval, ed25519, fmt, hss, jcs, note, p256

KINDS = approval.KINDS
LOG_KIND = "ed25519"
DECISION_V = 1    # matches the decision object in the day-one surfaces spec (section 6)
MAX_ROLE_KEYS = 64                  # owners, and approvers, in one roles statement (ROLE-4, section 14.2)
MAX_CREDENTIAL_ID = 1023            # bytes of a WebAuthn credential ID (WebAuthn's own limit; ROLE-2)
NONCE = re.compile(r"[A-Za-z0-9_-]{16,128}")
ITEM_PROPOSAL = "proposal:"
DEFAULT_MINUTES = 10                # how long a decision made on this machine is good for, by default
CHANGE_TARGETS = ("caps", "reflection", "witnesses", "sealed-run")      # with paper:<name>
VALUE_TARGETS = ("reflection", "witnesses", "sealed-run")               # a change row of these holds `value`

# A roles row's data (ROLE-1): name -> (type, required). check._types reads these tables.
ROLES_FIELDS = {"disc": ("str", True), "profile": ("str", True), "seq": ("int", True),
                "genesis_nonce": ("str", False), "log": ("obj", True), "owners": ("list", True),
                "approvers": ("list", True), "pq": ("obj", False), "decision": ("obj", True),
                "approval": ("obj", True), "approval_pq": ("obj", False),
                "approval_pq_new": ("obj", False)}
GENESIS_NONCE = re.compile(r"[0-9a-f]{32}")      # 128 random bits, in the first roles statement only (ROLE-3)
# A key entry (ROLE-2), by kind.
KEY_FIELDS = {
    "ed25519": {"kind": ("str", True), "public": ("str", True), "fingerprint": ("digest", True),
                "custody": ("str", False), "scope": ("list", False)},
    "es256": {"kind": ("str", True), "public": ("str", True), "fingerprint": ("digest", True),
              "custody": ("str", False), "scope": ("list", False)},
    "webauthn-es256": {"kind": ("str", True), "public": ("str", True), "fingerprint": ("digest", True),
                       "credential_id": ("str", True), "rp_id": ("str", True), "origin": ("str", True),
                       "custody": ("str", False), "scope": ("list", False)},
}
# An approver's scope (ROLE-9): what it may approve. change: a ledger change (papers, caps, reflection, witnesses);
# growth: an accept or decline. lift_once, keep_paused and call name decisions recorded outside the disc's own logs
# (a daemon's lift of a pause, its keeping of one, an approval of one call): the format names them so that one roles
# statement carries them, and what they authorise is for the software that records those decisions to check. No
# scope: every decision an approver approves, as before.
SCOPES = ("change", "growth", "lift_once", "keep_paused", "call")
ROW_SCOPE = {"change": "change", "accept": "growth", "decline": "growth"}
# The decision object (APR-10). after_row: the digest of the row its row follows in its log (APR-12); lock_row, in a
# growth decision only: the lock row whose roles are in force for it (ROLE-6); growth_row, in a roles statement's
# decision only: the growth log's last row when it was approved (ROLE-8).
DECISION_FIELDS = {"v": ("int", True), "agent": ("digest", True), "item": ("str", True), "action": ("str", True),
                   "target": ("str", True), "before_sha256": ("digest?", True), "after_sha256": ("digest?", True),
                   "diff_sha256": ("digest", True), "after_row": ("digest", True), "lock_row": ("digest", False),
                   "growth_row": ("digest", False), "issued_at": ("time", True), "expires_at": ("time", True),
                   "nonce": ("str", True), "reason": ("str", False), "line": ("str", False)}
# An approval (APR-15), by kind.
APPROVAL_FIELDS = {
    "ed25519": {"kind": ("str", True), "key": ("digest", True), "sig": ("str", True)},
    "es256": {"kind": ("str", True), "key": ("digest", True), "sig": ("str", True)},
    "webauthn-es256": {"kind": ("str", True), "key": ("digest", True), "credential_id": ("str", True),
                       "authenticator_data": ("str", True), "client_data_json": ("str", True),
                       "sig": ("str", True)},
}


# The post-quantum approval (section 3.3.1, PQ-1 to PQ-6): one kind, beside a classical approval and never alone. A
# roles statement's `pq` names its key and the decision items that need it; a decided row's `approval_pq` carries it.
PQ_KIND = hss.KIND
PQ_FIELDS = {"key": ("obj", True), "required_for": ("list", False)}
PQ_KEY_FIELDS = {"kind": ("str", True), "public": ("str", True), "fingerprint": ("digest", True),
                 "custody": ("str", False)}
APPROVAL_PQ_FIELDS = {"kind": ("str", True), "key": ("digest", True), "sig": ("str", True)}
PQ_ITEMS = ("change", "roles", "accept", "decline")      # a decision's item, as required_for names it
PQ_DEFAULT = ("change", "roles")
NOT_CHECKED = "approval kind not checked by this version"
# what a row's statement leaves out: the decision and the approvals of it (section 11)
UNSIGNED = ("decision", "approval", "approval_pq", "approval_pq_new")


class KeyProblem(ValueError):
    """A key entry that is not one (ROLE-2): .must is the identifier."""

    def __init__(self, msg, must="ROLE-2"):
        super().__init__(msg)
        self.must = must


def _type_ok(typ, v):
    return {"str": isinstance(v, str), "int": isinstance(v, int) and not isinstance(v, bool),
            "obj": isinstance(v, dict), "list": isinstance(v, list), "digest": fmt.is_digest(v),
            "digest?": v is None or fmt.is_digest(v), "time": fmt.is_time(v)}[typ]


def fields_problem(obj, spec, where):
    """Why obj is not an object with exactly the fields of spec, of their types (FIELD-1), or None."""
    if not isinstance(obj, dict):
        return "%s is not a JSON object" % where
    for k in obj:
        if k not in spec:
            return "%s holds a field the format does not define: %r" % (where, k)
    for k, (typ, required) in spec.items():
        if k not in obj:
            if required:
                return "%s lacks %r" % (where, k)
            continue
        if not _type_ok(typ, obj[k]):
            return "%s: %r is not of the right type (%s)" % (where, k, typ)
    return None


def b64(s, what):
    """The bytes of a field in canonical base64 (section 1.2); ValueError naming the field otherwise."""
    if not isinstance(s, str):
        raise ValueError("%s is not a string" % what)
    try:
        return note.b64decode(s, canonical=True)
    except note.NoteError:
        raise ValueError("%s is not canonical base64" % what) from None


class Key:
    """A key named in a roles statement: kind, public (bytes), fingerprint, custody, and for webauthn-es256 the
    registration (credential ID, RP ID, origin)."""

    def __init__(self, kind, public, credential_id=None, rp_id=None, origin=None, custody=None, scope=None):
        self.kind, self.public = kind, bytes(public)
        self.credential_id, self.rp_id, self.origin, self.custody = credential_id, rp_id, origin, custody
        self.scope = tuple(scope) if scope is not None else None
        self.fingerprint = approval.fingerprint(kind, self.public)

    @property
    def id(self):
        """How an approval names the key: its kind and fingerprint."""
        return (self.kind, self.fingerprint)

    def registration(self):
        return approval.Registration(self.credential_id, self.public, self.rp_id, self.origin)

    def entry(self):
        """The key entry (ROLE-2) for this key."""
        e = {"kind": self.kind, "public": note.b64encode(self.public), "fingerprint": self.fingerprint}
        if self.kind == "webauthn-es256":
            e.update({"credential_id": note.b64encode(self.credential_id), "rp_id": self.rp_id,
                      "origin": self.origin})
        if self.custody is not None:
            e["custody"] = self.custody
        if self.scope is not None:
            e["scope"] = list(self.scope)
        return e

    def may(self, word):
        """True if this key's scope lets it approve a decision of this scope word (ROLE-9): no scope, everything."""
        return self.scope is None or word in self.scope

    @property
    def label(self):
        """The key as the tools print it, and as every command that takes a key's fingerprint takes it back:
        <kind>:sha256:<64 hex digits> (label())."""
        return label(self.kind, self.fingerprint)

    def describe(self):
        return "key %s" % self.label


def label(kind, fingerprint):
    """A key as the tools print it: its kind and fingerprint, <kind>:sha256:<64 hex digits>. Every command that takes
    a key's fingerprint (trigpoint-verify --owner, trigpoint-disc import --owner, roles --remove-owner and
    --remove-approver) takes this form back, and the bare fingerprint sha256:<64 hex digits> too."""
    return "%s:%s" % (kind, fingerprint)


FINGERPRINT_ARG = re.compile(r"(?:(ed25519|es256|webauthn-es256):)?(sha256:[0-9a-f]{64})")


def parse_key(entry, where="a key entry", log=False):
    """ROLE-2: a key entry, as a Key. KeyProblem if it is not one. log: the log key, which is Ed25519 (ROLE-2)."""
    kind = entry.get("kind") if isinstance(entry, dict) else None
    if not isinstance(kind, str) or kind not in KINDS:
        raise KeyProblem("%s has no kind among %s" % (where, ", ".join(KINDS)))
    if log and kind != LOG_KIND:
        raise KeyProblem("%s is a %s key, but the log key signs checkpoints and the manifest as signed notes, so "
                         "it is an Ed25519 key" % (where, kind))
    why = fields_problem(entry, KEY_FIELDS[kind], where)
    if why:
        raise KeyProblem(why)
    try:
        pub = b64(entry["public"], "%s's public" % where)
    except ValueError as e:
        raise KeyProblem(str(e)) from None
    if kind == "ed25519":
        if len(pub) != 32 or not ed25519.valid_public(pub):
            raise KeyProblem("%s's public is not an Ed25519 public key that SIG-2 accepts" % where)
    else:
        bad = p256.check_public(pub)
        if bad is not None:
            raise KeyProblem("%s's public is not a P-256 key that APR-4 accepts: %s" % (where, bad))
    if entry["fingerprint"] != approval.fingerprint(kind, pub):
        raise KeyProblem("%s's fingerprint is not the fingerprint of its public key (APR-2)" % where)
    custody = entry.get("custody")
    if custody is not None and custody not in fmt.CUSTODY:
        raise KeyProblem("%s's custody %r is not one of the custody words %s" % (where, custody,
                                                                                 ", ".join(fmt.CUSTODY)), "KEY-2")
    scope = entry.get("scope")
    if scope is not None:
        if log:
            raise KeyProblem("%s holds a scope: the log key approves nothing, so it has none" % where, "ROLE-9")
        if not scope or len(scope) > len(SCOPES) or not all(isinstance(w, str) and w in SCOPES for w in scope) \
                or len(set(scope)) != len(scope):
            raise KeyProblem("%s's scope is not 1 to %d distinct scope words among %s" % (
                where, len(SCOPES), ", ".join(SCOPES)), "ROLE-9")
    cred = rp = origin = None
    if kind == "webauthn-es256":
        try:
            cred = b64(entry["credential_id"], "%s's credential_id" % where)
        except ValueError as e:
            raise KeyProblem(str(e)) from None
        if not 1 <= len(cred) <= MAX_CREDENTIAL_ID:
            raise KeyProblem("%s's credential_id is not 1 to %d bytes" % (where, MAX_CREDENTIAL_ID))
        rp, origin = entry["rp_id"], entry["origin"]
        if not rp or not origin:
            raise KeyProblem("%s's rp_id and origin are not both non-empty" % where)
    return Key(kind, pub, cred, rp, origin, custody, scope)


def statement(data):
    """A row's statement: its data without decision, approval, approval_pq and approval_pq_new (section 11)."""
    return {k: v for k, v in data.items() if k not in UNSIGNED}


def statement_digest(data):
    return fmt.digest(jcs.dumps(statement(data)))


def value_digest(value):
    """The digest a change row's `to` gives for a target whose content lives in the manifest (CHG-1)."""
    return fmt.digest(jcs.dumps(value))


def agent_of(first_roles_data):
    """The disc's agent value (APR-11): the digest of the JCS bytes of its first roles statement."""
    return statement_digest(first_roles_data)


def expected(row_type, data, previous_roles=None, proposal_target=None, *, after_row):
    """What a decision for this row must say (APR-12), as {field: value}: item, action, target, before_sha256,
    after_sha256, diff_sha256 and after_row. previous_roles: the data of the roles row in force before a roles row
    (None for the first). proposal_target: the target of the proposal a growth decision decides. after_row: the
    digest of the row this row follows in its log, which is its `prev` (fmt.GENESIS for row 0). A growth decision's
    lock_row and a roles statement's growth_row are judged against the other log (ROLE-6, ROLE-8), not here."""
    diff = statement_digest(data)
    if row_type == "change":
        return {"item": "change", "action": "approve", "target": data.get("target"),
                "before_sha256": data.get("from"), "after_sha256": data.get("to"), "diff_sha256": diff,
                "after_row": after_row}
    if row_type == "roles":
        return {"item": "roles", "action": "approve", "target": "roles",
                "before_sha256": statement_digest(previous_roles) if previous_roles is not None else None,
                "after_sha256": diff, "diff_sha256": diff, "after_row": after_row}
    if row_type in ("accept", "decline"):
        return {"item": ITEM_PROPOSAL + str(data.get("id")), "action": "approve" if row_type == "accept" else "decline",
                "target": proposal_target, "before_sha256": None, "after_sha256": data.get("sha256"),
                "diff_sha256": diff, "after_row": after_row}
    raise ValueError("no decision is defined for a %r row" % row_type)


def genesis_problem(d):
    """ROLE-3 on genesis_nonce: the first roles statement (seq 0) holds one, 32 lowercase hex digits (128 random
    bits), so that a disc begun again under the same id and keys has another agent value (APR-11); a later one holds
    none. None when it holds."""
    seq = d.get("seq")
    has = "genesis_nonce" in d
    if seq == 0 and not isinstance(seq, bool):
        if not has:
            return "the first roles statement holds no genesis_nonce (128 random bits, as 32 lowercase hex digits)"
        if not isinstance(d["genesis_nonce"], str) or not GENESIS_NONCE.fullmatch(d["genesis_nonce"]):
            return "the first roles statement's genesis_nonce is not 32 lowercase hex digits"
        return None
    if has:
        return "only the first roles statement holds a genesis_nonce; this one is roles statement %s" % (
            jcs.dumps(seq).decode()[:20] if seq is not None else "with no seq")
    return None


def random_genesis_nonce():
    """128 random bits, as 32 lowercase hex digits, for a disc's first roles statement (ROLE-3)."""
    import os
    return os.urandom(16).hex()


def place_problems(k, j, g_k, g_next):
    """ROLE-8: a growth decision at growth row j, whose lock_row has roles statement k in force, against that
    statement's growth_row index g_k and the next statement's g_next (None if there is none). Each growth_row index
    is the growth row it names, -1 for the genesis value. The two logs must agree on the order: the decision stands
    after roles statement k's growth_row, and not after the next one's (which would put the next statement before
    it, while its lock_row puts the next statement after it). [why], empty when they agree."""
    out = []
    if g_k is not None and not g_k < j:
        out.append("it stands at growth row %d, but its lock_row names a lock row at or after roles statement %d, "
                   "which was approved when the growth log ended at %s: the two logs disagree on which came first"
                   % (j, k, "no row (it was empty)" if g_k < 0 else "row %d" % g_k))
    if g_next is not None and j > g_next:
        out.append("roles statement %d was approved when the growth log ended at %s, before this decision, so the "
                   "roles in force for it are statement %d's or later, but its lock_row names a lock row before that "
                   "statement: a decision overtaken by a roles statement is made again" % (
                       k + 1, "no row (it was empty)" if g_next < 0 else "row %d" % g_next, k + 1))
    return out


def decision_problems(decision, want, agent, row_time, decline=False):
    """[(identifier, why)] for a decision object against what its row needs: its form (APR-10), its agent (APR-11),
    that it says what the row does (APR-12), its times (APR-13) and its nonce's form (APR-14; uniqueness is the
    caller's, since it spans the disc). Empty when the decision holds."""
    why = fields_problem(decision, DECISION_FIELDS, "the decision")
    if why:
        return [("APR-10", why)]
    out = []
    if decision["v"] != DECISION_V:
        out.append(("APR-10", "the decision's v is %r, not %d" % (decision["v"], DECISION_V)))
    has = ("reason" in decision, "line" in decision)
    if decline and has != (True, True):
        out.append(("APR-10", "a decline's decision holds reason and line"))
    if not decline and any(has):
        out.append(("APR-10", "only a decline's decision holds reason or line"))
    if decline and has == (True, True) and not decision["reason"]:
        out.append(("APR-10", "a decline's reason is empty"))
    item = want.get("item")
    growth = isinstance(item, str) and item.startswith(ITEM_PROPOSAL)
    if growth != ("lock_row" in decision):
        out.append(("APR-10", "a growth decision's decision holds lock_row, and no other does" if growth else
                    "only a growth decision's decision holds lock_row"))
    if (item == "roles") != ("growth_row" in decision):
        out.append(("APR-10", "a roles statement's decision holds growth_row, and no other does" if item == "roles"
                    else "only a roles statement's decision holds growth_row"))
    if not NONCE.fullmatch(decision["nonce"]):
        out.append(("APR-14", "the decision's nonce is not 16 to 128 characters of A-Z, a-z, 0-9, _ and -"))
    if agent is not None and decision["agent"] != agent:
        out.append(("APR-11", "the decision is for another disc: its agent is %s, not this disc's %s"
                    % (decision["agent"], agent)))
    for k, v in want.items():
        if k == "after_row":
            continue
        if decision[k] != v:
            out.append(("APR-12", "the decision's %s is %s, but the row it approves needs %s"
                        % (k, jcs.dumps(decision[k]).decode()[:80], jcs.dumps(v).decode()[:80])))
    if "after_row" in want and decision["after_row"] != want["after_row"]:
        got = want["after_row"] if isinstance(want["after_row"], str) else jcs.dumps(want["after_row"]).decode()
        out.append(("APR-12", "the decision's after_row is %s, but its row follows the row %s: a decision binds its "
                    "place, so one dropped, moved or overtaken is made again" % (decision["after_row"], got[:80])))
    if not decision["issued_at"] < decision["expires_at"]:
        out.append(("APR-13", "the decision's issued_at (%s) is not before its expires_at (%s)"
                    % (decision["issued_at"], decision["expires_at"])))
    if isinstance(row_time, str) and decision["expires_at"] < row_time:
        out.append(("APR-13", "the decision expired (%s) before the row that records it was written (%s, by the "
                    "writer's clock)" % (decision["expires_at"], row_time)))
    return out


def form_problems(decision):
    """[(identifier, why)] for a decision object judged alone, with no place: its form (APR-10), its nonce's form
    (APR-14) and its times' order (APR-13). What a signing tool checks before it signs when no place is at hand
    (APR-16); what the row needs (APR-11, APR-12) is judged where the place is."""
    why = fields_problem(decision, DECISION_FIELDS, "the decision")
    if why:
        return [("APR-10", why)]
    item, action = decision["item"], decision["action"]
    out = []
    if not (item in ("change", "roles") or item.startswith(ITEM_PROPOSAL) and len(item) > len(ITEM_PROPOSAL)):
        out.append(("APR-10", "the decision's item is %r: change, roles, or proposal:<proposal id>"
                    % one_line_text(item)))
    if action not in ("approve", "decline"):
        out.append(("APR-10", "the decision's action is %r: approve, or decline" % one_line_text(action)))
    elif action == "decline" and not item.startswith(ITEM_PROPOSAL):
        out.append(("APR-10", "only a growth decision is a decline"))
    return out + decision_problems(decision, {"item": item}, None, None, decline=action == "decline")


def one_line_text(s):
    return s if len(s) <= 80 and s.isprintable() else (s[:80].encode("unicode_escape").decode("ascii") + "...")


def approval_problem(appr, h, keys):
    """None if appr is an approval of H by one of keys ({(kind, fingerprint): Key}), else (identifier, why). The
    checks run in a fixed order and stop at the first that fails; a failed check never reads as ok."""
    kind = appr.get("kind") if isinstance(appr, dict) else None
    if not isinstance(kind, str) or kind not in KINDS:
        return ("APR-15", "the approval's kind is not one of %s" % ", ".join(KINDS))
    why = fields_problem(appr, APPROVAL_FIELDS[kind], "the approval")
    if why:
        return ("APR-15", why)
    key = keys.get((kind, appr["key"]))
    if key is None:
        return ("APR-15", "the approval is by the key %s, which the roles in force do not authorise for this "
                "decision" % label(kind, appr["key"]))
    try:
        sig = b64(appr["sig"], "the approval's sig")
        if kind == "webauthn-es256":
            a = approval.Assertion(b64(appr["authenticator_data"], "authenticator_data"),
                                   b64(appr["client_data_json"], "client_data_json"), sig,
                                   b64(appr["credential_id"], "credential_id"), key.fingerprint)
    except ValueError as e:
        return ("APR-15", str(e))
    if kind == "ed25519":
        res = approval.check_ed25519(h, key.public, sig, key.fingerprint)
        must = "APR-3"
    elif kind == "es256":
        res = approval.check_es256(h, key.public, sig, key.fingerprint)
        must = "APR-6"
    else:
        res = approval.check_webauthn_es256(h, a, key.registration())
        must = {"up": "APR-9", "uv": "APR-9"}.get(res.code, "APR-8")
    if res.ok is not True:
        return (must, "the %s approval does not check out (%s): %s" % (kind, res.code, res.reason))
    return None


def read_roles(d, where="the roles statement", statement_only=False):
    """ROLE-1, ROLE-2 and ROLE-4 for a roles row's data. Returns (parsed, problems): parsed is {"log": Key,
    "owners": {id: Key}, "approvers": {id: Key}}, or None when the statement names no usable log key, owner and
    approver; problems is [(identifier, why)], empty when the statement holds. statement_only: the statement before
    its decision and approval are added (the writer's check). (Its seq, disc and profile, ROLE-3,
    and its approval, ROLE-5, are judged against the ledger by the caller.)"""
    spec = {k: v for k, v in ROLES_FIELDS.items()
            if not statement_only or k not in UNSIGNED}
    why = fields_problem(d, spec, where)
    if why:
        return None, [("ROLE-1", why)]
    out, problems = {"owners": {}, "approvers": {}, "log": None}, []
    try:
        out["log"] = parse_key(d["log"], "%s's log key" % where, log=True)
    except KeyProblem as e:
        problems.append((e.must, str(e)))
    for field in ("owners", "approvers"):
        entries = d[field]
        if not entries:
            problems.append(("ROLE-4", "%s names no %s: a roles statement names at least one owner and at least one "
                             "approver" % (where, field[:-1])))
            continue
        if len(entries) > MAX_ROLE_KEYS:            # a bound (section 14.2): refused before any key is read
            problems.append(("ROLE-4", "%s names %d %s, more than the %d the format allows" % (
                where, len(entries), field, MAX_ROLE_KEYS)))
            continue
        for j, e in enumerate(entries):
            try:
                k = parse_key(e, "%s's %s[%d]" % (where, field, j))
            except KeyProblem as x:
                problems.append((x.must, str(x)))
                continue
            if k.id in out[field]:
                problems.append(("ROLE-4", "%s names the %s twice among its %s" % (where, k.describe(), field)))
            out[field][k.id] = k
    for k in out["owners"].values():
        if k.scope is not None:
            problems.append(("ROLE-9", "%s gives the owner %s a scope: an owner approves the roles statement, "
                             "which a scope never limits" % (where, k.describe())))
    for kid in sorted(set(out["owners"]) & set(out["approvers"])):
        o, a = out["owners"][kid].entry(), out["approvers"][kid].entry()
        if "scope" in a:
            problems.append(("ROLE-9", "%s gives the %s a scope among its approvers, but names it among its owners "
                             "too: an owner's approvals are not limited by a scope" % (where,
                                                                                    out["owners"][kid].describe())))
        for e in (o, a):
            e.pop("custody", None)
            e.pop("scope", None)
        if o != a:
            problems.append(("ROLE-4", "%s names the %s among its owners and among its approvers with two different "
                             "entries: a key named in both lists has one registration" % (where,
                                                                                         out["owners"][kid].describe())))
    if out["log"] is not None:
        for field in ("owners", "approvers"):
            if any(k.fingerprint == out["log"].fingerprint for k in out[field].values()):
                problems.append(("ROLE-4", "%s names its log key among its %s: the log key signs checkpoints and "
                                 "the manifest, and never approves" % (where, field)))
    out["pq"] = None
    if "pq" in d:
        try:
            out["pq"] = parse_pq(d["pq"], "%s's pq" % where)
        except KeyProblem as e:
            problems.append((e.must, str(e)))
    # one that names a log key, an owner and an approver is used as the roles in force even when another of its
    # rules fails (the caller reports it), so that later rows are judged against what the ledger says
    usable = out["log"] is not None and out["owners"] and out["approvers"]
    return (out if usable else None), problems


def history_marks(statements):
    """For the roles statements read so far (each as read_roles parses it, in order; None for one it could not use):
    ({fingerprint: (seq, label)} of every key named as the log key, {fingerprint: (seq, label, field)} of every key
    named as an owner or approver), each at the first statement that names it. ROLE-4 across the roles history."""
    logs, auth = {}, {}
    for seq, parsed in enumerate(statements):
        add_marks(logs, auth, seq, parsed)
    return logs, auth


def add_marks(logs, auth, seq, parsed):
    """Add one roles statement (as read_roles parses it, or None) to history_marks' two maps."""
    if parsed is None:
        return
    if parsed.get("log") is not None:
        logs.setdefault(parsed["log"].fingerprint, (seq, parsed["log"].label))
    for field in ("owners", "approvers"):
        for k in parsed[field].values():
            auth.setdefault(k.fingerprint, (seq, k.label, field))


def history_problems(logs, auth, parsed, where="the roles statement"):
    """ROLE-4 across the roles history: a key that is or ever was an owner or an approver of the disc is never named
    its log key by a later roles statement, and a key that is or ever was its log key is never named an owner or an
    approver. logs and auth: history_marks of the statements before this one. [(identifier, why)]. (Within one
    statement, read_roles judges it.)"""
    out = []
    if parsed is None:
        return out
    lk = parsed.get("log")
    if lk is not None and lk.fingerprint in auth:
        seq, lab, field = auth[lk.fingerprint]
        out.append(("ROLE-4", "%s names as its log key the key %s, which roles statement %d names among its %s: a key "
                    "that is or ever was an owner or an approver of the disc is never its log key, so the log key "
                    "never approves, in this disc or in a copy cut back to before this statement" % (
                        where, lab, seq, field)))
    for field in ("owners", "approvers"):
        for k in parsed[field].values():
            if k.fingerprint in logs and (lk is None or k.fingerprint != lk.fingerprint):
                seq, lab = logs[k.fingerprint]
                out.append(("ROLE-4", "%s names among its %s the key %s, which roles statement %d names as the log key: "
                            "a key that is or ever was the disc's log key is never an owner or an approver, so the "
                            "log key never approves" % (where, field, lab, seq)))
    return out


def make_decision(want, agent, issued_at, expires_at, nonce=None, key=None, reason=None, line=None, lock_row=None,
                  growth_row=None):
    """A decision object (APR-10) saying `want` (expected()'s fields). With no nonce, a LocalKey's nonce. lock_row: a
    growth decision's (ROLE-6); growth_row: a roles statement's (ROLE-8)."""
    d = {"v": DECISION_V, "agent": agent, "issued_at": issued_at, "expires_at": expires_at}
    d.update(want)
    if lock_row is not None:
        d["lock_row"] = lock_row
    if growth_row is not None:
        d["growth_row"] = growth_row
    if want.get("action") == "decline":
        d["reason"], d["line"] = reason, line
    if nonce is None:
        d["nonce"] = ""
        d["nonce"] = key.nonce({k: v for k, v in d.items() if k != "nonce"})
    else:
        d["nonce"] = nonce
    return d


# ---------------------------------------------------------------- the writer's side

ES256_BEGIN = "-----BEGIN TRIGPOINT ES256 PRIVATE KEY-----"
ES256_END = "-----END TRIGPOINT ES256 PRIVATE KEY-----"


def es256_key_text(priv):
    """An es256 private key file (keygen --kind es256). Its first line holds the private-key mark MEM-5 looks for."""
    return "%s\n%064x\n%s\n" % (ES256_BEGIN, priv, ES256_END)


class KeyRefused(ValueError):
    """A key file this command reads, refused by a rule of the format (a witness's key offered to approve, APR-16):
    a refusal, exit 1. Any other ValueError from LocalKey.from_text is a file that holds no key the command reads:
    an argument it cannot use, exit 2."""


class LocalKey:
    """A key file on the owner's own machine, read to make an approval here: an Ed25519 key (a signer key, as
    keygen writes owner.key) or an es256 key (keygen --kind es256). The writer never makes an approval with any other
    key it holds: it refuses this one when it is the log key, or a key the roles in force do not authorise."""

    def __init__(self, kind, private):
        self.kind = kind
        if kind == "ed25519":
            self._seed = bytes(private)
            self.public = ed25519.public_key(self._seed)
        elif kind == "es256":
            from . import p256_sign
            self._priv = int(private)
            self.public = p256_sign.public_key(self._priv)
        else:
            raise ValueError("a key file holds an ed25519 or es256 key, not %r" % kind)
        self.fingerprint = approval.fingerprint(kind, self.public)
        self.name = None                 # an Ed25519 key file's key name, when it was read from one

    @property
    def id(self):
        return (self.kind, self.fingerprint)

    @property
    def label(self):
        return label(self.kind, self.fingerprint)

    @classmethod
    def from_text(cls, text):
        t = text.strip()
        if t.startswith(ES256_BEGIN):
            lines = t.splitlines()
            if len(lines) != 3 or lines[2] != ES256_END or not re.fullmatch(r"[0-9a-f]{64}", lines[1]):
                raise ValueError("not an es256 key file (three lines: its begin line, 64 lowercase hex digits, its "
                                 "end line)")
            return cls("es256", int(lines[1], 16))
        try:
            s = note.Signer.from_skey(t)
        except note.NoteError as e:
            raise ValueError("not a private key file this command reads (an Ed25519 signer key, as keygen writes, or "
                             "an es256 key): %s" % e) from None
        if s.alg != note.ALG_ED25519:
            raise KeyRefused("this is a witness's key (type %#04x): a witness key signs cosignatures and refusal "
                             "records only (SPEC.md WTN-6), and never approves a decision (APR-16)" % s.alg)
        k = cls("ed25519", s.seed)
        k.name = s.name                  # the key name the file gives it (keygen: trigpoint/<disc id>/<role>)
        return k

    @classmethod
    def from_file(cls, path):
        from .safeio import read_input           # a FIFO, a socket or a device is refused at once, never read
        return cls.from_text(read_input(path).decode("ascii"))

    def _secret(self):
        return self._seed if self.kind == "ed25519" else self._priv.to_bytes(32, "big")

    def nonce(self, unsigned):
        """A nonce for a decision made here, from the key and the decision's other fields (as RFC 6979 makes its k):
        the same decision gives the same nonce, so a writer rebuilds a disc byte for byte, and two decisions that
        differ in any field get different nonces."""
        mac = hmac.new(self._secret(), b"trigpoint-disc/0 nonce\n" + jcs.dumps(unsigned), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(mac[:16]).rstrip(b"=").decode("ascii")

    def approve(self, h):
        """An approval of H (32 bytes) by this key, in its kind (APR-3 or APR-6)."""
        if self.kind == "ed25519":
            sig = ed25519.sign(self._seed, bytes(h))
        else:
            from . import p256_sign
            sig = p256_sign.sign(self._priv, bytes(h))
        return {"kind": self.kind, "key": self.fingerprint, "sig": note.b64encode(sig)}


class Given:
    """A decision and its approval made elsewhere (on a phone, say), recorded exactly as given."""

    def __init__(self, decision, approval_, approval_pq=None, approval_pq_new=None):
        self.decision, self.approval, self.approval_pq = decision, approval_, approval_pq
        self.approval_pq_new = approval_pq_new

    @classmethod
    def from_json(cls, data):
        """An approval file: one JSON object holding `decision` and `approval`, and optionally `h` and
        `challenge` (as trigpoint-disc decision prints them), which must then be the decision's."""
        try:
            obj = jcs.loads(data, ints_only=True)
        except jcs.JCSError as e:
            raise ValueError("the approval file is not JSON the format accepts: %s (SPEC.md %s)"
                             % (e, e.rule or "JCS-2")) from None
        if not isinstance(obj, dict) or not {"decision", "approval"} <= set(obj) or \
                not set(obj) <= {"decision", "approval", "approval_pq", "approval_pq_new", "h", "challenge",
                                 "roles"}:
            raise ValueError("an approval file is one JSON object holding decision and approval (and, as "
                             "trigpoint-disc decision prints them, h, challenge and roles, and an approval_pq when "
                             "the roles require one) (SPEC.md APR-15)")
        if "roles" in obj and not isinstance(obj["roles"], dict):
            raise ValueError("the approval file's roles is a JSON object (log_key and may_approve), as "
                             "trigpoint-disc decision prints it (SPEC.md APR-16)")
        if not isinstance(obj["decision"], dict):
            raise ValueError("the approval file's decision is not a JSON object (SPEC.md APR-10)")
        if not isinstance(obj["approval"], dict):
            raise ValueError("the approval file's approval is not a JSON object (SPEC.md APR-15)")
        # the decision's form and the approval's, before anything reads a field of either: a field of the wrong type
        # (a lock_row that is a list, say) is a refusal naming its rule, never a fault of this program
        why = fields_problem(obj["decision"], DECISION_FIELDS, "the decision")
        if why:
            raise ValueError("%s (SPEC.md APR-10)" % why)
        kind = obj["approval"].get("kind")
        if not isinstance(kind, str) or kind not in KINDS:
            raise ValueError("the approval's kind is not one of %s (SPEC.md APR-15)" % ", ".join(KINDS))
        why = fields_problem(obj["approval"], APPROVAL_FIELDS[kind], "the approval")
        if why:
            raise ValueError("%s (SPEC.md APR-15)" % why)
        for name, rule in (("approval_pq", "PQ-2"), ("approval_pq_new", "PQ-7")):
            if name in obj:
                why = fields_problem(obj[name], APPROVAL_PQ_FIELDS, "the " + name)
                if why:
                    raise ValueError("%s (SPEC.md %s)" % (why, rule))
        h = approval.decision_hash(obj["decision"])
        if "h" in obj and obj["h"] != h.hex():
            raise ValueError("the approval file's h is not the hash of its decision (SPEC.md APR-1)")
        if "challenge" in obj and obj["challenge"] != approval.b64url(h):
            raise ValueError("the approval file's challenge is not base64url of the hash of its decision (SPEC.md "
                             "APR-8)")
        return cls(obj["decision"], obj["approval"], obj.get("approval_pq"), obj.get("approval_pq_new"))


class Propose:
    """No approval yet: the writer builds the decision object, with these times and nonce, and returns it without
    writing anything (trigpoint-disc decision)."""

    def __init__(self, issued_at, expires_at, nonce):
        self.issued_at, self.expires_at, self.nonce = issued_at, expires_at, nonce


def later(time, minutes):
    """A disc time `minutes` after another."""
    return fmt.format_time((fmt.time_seconds(time) + minutes * 60) * 1000 + int(time[20:23]))


def random_nonce():
    import os
    return base64.urlsafe_b64encode(os.urandom(16)).rstrip(b"=").decode("ascii")


def key_from_spec(text):
    """A key for a roles statement, from text: a key entry (a JSON object, ROLE-2, the only form that can name a
    webauthn-es256 registration), or a key literal in a pin's form (VER-7): the base64 of a 32-byte Ed25519 key,
    an Ed25519 verifier key, or es256:<base64 of the 65-byte point>."""
    t = text.strip()
    if t.startswith("{"):
        try:
            entry = jcs.loads(t.encode("utf-8"), ints_only=True)
        except jcs.JCSError as e:
            raise ValueError("not a key entry: %s" % e) from None
        return parse_key(entry)
    kind, pub, _ = parse_key_literal(t)
    if kind is None or pub is None:
        raise ValueError("not a key: give a key entry (JSON), an Ed25519 key (base64 or verifier key) or "
                         "es256:<base64 of the 65-byte point>")
    return Key(kind, pub)


def parse_key_literal(s):
    """(kind, public bytes or None, name or None) for a key literal (VER-7), or (None, None, None) when s is not in
    the form of one. A fingerprint literal <kind>:sha256:<hex> gives (kind, None, None) and its fingerprint is read
    by literal_fingerprint. Raises ValueError for a literal in key form that its kind refuses."""
    if len(s) == 44:
        try:
            raw = note.b64decode(s, canonical=True)
        except note.NoteError:
            raw = None
        if raw is not None and len(raw) == 32:
            if not ed25519.valid_public(raw):
                raise ValueError("not an Ed25519 public key of prime order")
            return "ed25519", raw, None
    for kind in ("es256", "webauthn-es256"):
        if s.startswith(kind + ":") and not s.startswith(kind + ":sha256:"):
            try:
                raw = note.b64decode(s[len(kind) + 1:], canonical=True)
            except note.NoteError:
                raise ValueError("%s: the key is not canonical base64" % kind) from None
            bad = p256.check_public(raw)
            if bad is not None:
                raise ValueError("%s: not a P-256 key APR-4 accepts: %s" % (kind, bad))
            return kind, raw, None
    m = re.fullmatch(r"(ed25519|es256|webauthn-es256):(sha256:[0-9a-f]{64})", s)
    if m:
        return m.group(1), None, None
    parts = s.split("+", 2)
    if len(parts) == 3 and note.valid_name(parts[0]) and re.fullmatch(r"[0-9a-f]{8}", parts[1]):
        try:
            v = note.Verifier.from_vkey(s)
        except note.NoteError as e:
            raise ValueError(str(e)) from None
        if v.alg != note.ALG_ED25519:
            raise ValueError("a key in verifier-key form is an Ed25519 key, type 0x01, here, and this one has type "
                             "%#04x%s" % (v.alg, " (a witness's cosignature key, which is never an owner, an approver "
                                                  "or a log key)" if v.alg == note.ALG_COSIGNATURE_V1 else ""))
        return "ed25519", v.public, v.name
    return None, None, None


def literal_fingerprint(s):
    m = re.fullmatch(r"(ed25519|es256|webauthn-es256):(sha256:[0-9a-f]{64})", s)
    return m.group(2) if m else None


def scope_problem(key, row_type):
    """ROLE-9 for an approval of a row by key: (identifier, why) if the key's scope doesn't let it approve that row,
    else None. A roles row's approval is an owner's, never scoped."""
    word = ROW_SCOPE.get(row_type)
    if word is None or key.may(word):
        return None
    return ("ROLE-9", "the approval is by the approver %s, whose scope (%s) does not hold %s: it may not approve a %s "
            "row" % (key.label, ", ".join(key.scope), word, row_type))


# ---------------------------------------------------------------- the post-quantum approval (section 3.3.1)

class PQKey:
    """The pq key a roles statement names (PQ-1): an hss-sha256-h10x2 public key, its fingerprint and custody."""

    kind = PQ_KIND
    scope = None
    credential_id = rp_id = origin = None

    def __init__(self, public, custody=None):
        self.public, self.custody = bytes(public), custody
        self.fingerprint = "sha256:" + hashlib.sha256(self.public).hexdigest()       # APR-2's rule (PQ-1)

    @property
    def id(self):
        return (self.kind, self.fingerprint)

    @property
    def label(self):
        return label(self.kind, self.fingerprint)

    def describe(self):
        return "key %s" % self.label

    def entry(self):
        e = {"kind": self.kind, "public": note.b64encode(self.public), "fingerprint": self.fingerprint}
        if self.custody is not None:
            e["custody"] = self.custody
        return e


class PQ:
    """A roles statement's `pq` (PQ-3): its key, and the decision items that need an approval_pq by it."""

    def __init__(self, key, required_for=None):
        self.key = key
        self.given = required_for is not None
        self.required_for = tuple(required_for) if required_for is not None else PQ_DEFAULT

    def requires(self, row_type):
        """True when a decision of this row type, judged by these roles, needs an approval_pq (PQ-4)."""
        return row_type in self.required_for

    def value(self):
        out = {"key": self.key.entry()}
        if self.given:
            out["required_for"] = list(self.required_for)
        return out


def parse_pq_key(entry, where):
    """PQ-1: a key entry of kind hss-sha256-h10x2, as a PQKey. KeyProblem if it is not one."""
    if not isinstance(entry, dict) or entry.get("kind") != PQ_KIND:
        raise KeyProblem("%s is not a key entry of kind %s" % (where, PQ_KIND), "PQ-1")
    why = fields_problem(entry, PQ_KEY_FIELDS, where)
    if why:
        raise KeyProblem(why, "PQ-1")
    try:
        pub = b64(entry["public"], "%s's public" % where)
    except ValueError as e:
        raise KeyProblem(str(e), "PQ-1") from None
    why = hss.key_problem(pub)
    if why is not None:
        raise KeyProblem("%s's public: %s" % (where, why), "PQ-1")
    k = PQKey(pub, entry.get("custody"))
    if entry["fingerprint"] != k.fingerprint:
        raise KeyProblem("%s's fingerprint is not the fingerprint of its public key (APR-2)" % where, "PQ-1")
    if k.custody is not None and k.custody not in fmt.CUSTODY:
        raise KeyProblem("%s's custody %r is not one of the custody words %s" % (where, k.custody,
                                                                                 ", ".join(fmt.CUSTODY)), "KEY-2")
    return k


def parse_pq(obj, where="the roles statement's pq"):
    """PQ-3 (with PQ-1 for its key): a roles statement's `pq`, as a PQ. KeyProblem if it is not one."""
    why = fields_problem(obj, PQ_FIELDS, where)
    if why:
        raise KeyProblem(why, "PQ-3")
    key = parse_pq_key(obj["key"], "%s's key" % where)
    rf = obj.get("required_for")
    if rf is not None:
        if not rf or not all(isinstance(w, str) and w in PQ_ITEMS for w in rf) or len(set(rf)) != len(rf):
            raise KeyProblem("%s's required_for is not 1 to %d distinct decision items among %s" % (
                where, len(PQ_ITEMS), ", ".join(PQ_ITEMS)), "PQ-3")
        if "roles" not in rf:
            raise KeyProblem("%s's required_for does not hold roles: a roles statement that replaced the pq key, or "
                             "dropped a required item, could then be approved by a classical key alone" % where,
                             "PQ-3")
    return PQ(key, rf)


def pq_history_problems(seen, current, data, parsed_pq, where="the roles statement"):
    """PQ-3 across the roles history. seen: the fingerprints of every pq key a roles statement before this one named,
    in order; current: the pq key of the statement before it (None if it named none). [(identifier, why)]."""
    out = []
    if seen and "pq" not in data:
        out.append(("PQ-3", "%s holds no pq, but a roles statement before it set one: once set, every later roles "
                    "statement holds pq (the disc stays PQ-locked)" % where))
    if parsed_pq is not None:
        fp = parsed_pq.key.fingerprint
        if fp in seen and fp != current:
            out.append(("PQ-3", "%s names as its pq key the key %s, which an earlier roles statement named and a later "
                        "one replaced: a pq key, once replaced, is never named again" % (where, parsed_pq.key.label)))
    return out


def approval_pq_problem(appr, h, pq, what="approval_pq", rule="PQ-4"):
    """PQ-2 with PQ-4 (an approval_pq, by the pq key of the roles judging its row) or PQ-7 (an approval_pq_new, `what`,
    by the pq key its own statement names, `rule`): (None, index, signature bytes) if appr is an approval of H by the
    key of pq, else ((identifier, why), None, None). (NOT_CHECKED, None, None) when this build has no HSS verifier
    (section 3.3.1's fallback)."""
    why = fields_problem(appr, APPROVAL_PQ_FIELDS, "the " + what)
    if why:
        return ("PQ-2", why), None, None
    if appr["kind"] != PQ_KIND:
        return ("PQ-2", "the %s's kind is %s, not %s" % (what, one_line_text(appr["kind"]), PQ_KIND)), None, None
    if pq is None:
        return (rule, "the row carries an %s, but %s name no pq key" % (
            what, "the roles that judge it" if rule == "PQ-4" else "its statement")), None, None
    if appr["key"] != pq.key.fingerprint:
        return (rule, "the %s is by the key %s, not the pq key of %s (%s)" % (
            what, label(PQ_KIND, appr["key"]), "the roles that judge it" if rule == "PQ-4" else "its own statement",
            pq.key.label)), None, None
    try:
        sig = b64(appr["sig"], "the %s's sig" % what)
    except ValueError as e:
        return ("PQ-2", str(e)), None, None
    if not hss.AVAILABLE:
        return NOT_CHECKED, None, None
    res = hss.check_h10x2(pq.key.public, h, sig)
    if not res.ok:
        return ("PQ-2", "the %s (%s) does not check out (%s): %s" % (what, PQ_KIND, res.code, res.reason)), None, None
    return None, res.index, sig


def introduces_pq(data, judging, first):
    """PQ-7: the PQ a roles row's statement names when it names another pq key than the roles judging it (a first
    pq key, or a replacement), so that the row must prove the new key can sign; None otherwise. first: the disc's
    first roles statement, which its own roles judge, so its approval_pq is the proof."""
    if first or not isinstance(data, dict) or "pq" not in data:
        return None
    try:
        mine = parse_pq(data["pq"])
    except KeyProblem:
        return None
    if judging is not None and judging.key.fingerprint == mine.key.fingerprint:
        return None
    return mine


def replaces_pq(data, judging):
    """True when a roles row's statement names another pq key than the one of the roles that judge it (PQ-6)."""
    mine = data.get("pq") if isinstance(data, dict) else None
    fp = mine.get("key", {}).get("fingerprint") if isinstance(mine, dict) and isinstance(mine.get("key"), dict) \
        else None
    return judging is not None and fp is not None and fp != judging.key.fingerprint


def index_problem(uses, fp, index, sig, replacing, row_type, what="approval_pq"):
    """PQ-5's reuse half and PQ-6, for an approval_pq (or approval_pq_new, `what`) that holds, at `index`, by the pq
    key fp; sig: its signature bytes; uses: {fp: {"at": {index: where}, "top": {q1: (top part, where)}}} of those
    read before it (note_index). The order across rows, PQ-5's other half, is order_problems'. [(identifier, why)]."""
    out = []
    u = uses.get(fp, {"at": {}, "top": {}})
    q1, top = index // hss.LEAVES, hss.top_part(sig)
    if index in u["at"]:
        out.append(("PQ-5", "its %s uses index %d of the pq key %s, which %s used before: each one-time key signs "
                    "once" % (what, index, label(PQ_KIND, fp), u["at"][index])))
    elif q1 in u["top"] and u["top"][q1][0] != top:
        out.append(("PQ-5", "its %s's top-level leaf %d of the pq key %s signs another bottom-level key, or the same "
                    "one again in another signature, than it signed in %s: the top level's one-time key at a leaf "
                    "signs once, so every signature under one top leaf carries the same top part, byte for byte"
                    % (what, q1, label(PQ_KIND, fp), u["top"][q1][1])))
    if index >= hss.TOP_LAST_LEAF and not (row_type == "roles" and replacing):
        out.append(("PQ-6", "its %s uses index %d, of the top level's last leaf (indices %d and up), which signs only "
                    "a roles decision that replaces the pq key" % (what, index, hss.TOP_LAST_LEAF)))
    return out


def note_index(uses, fp, index, sig, where):
    u = uses.setdefault(fp, {"at": {}, "top": {}})
    u["at"].setdefault(index, where)
    top = hss.top_part(sig)
    if top is not None:
        u["top"].setdefault(index // hss.LEAVES, (top, where))


def pq_maxima(order, bind, counts, fp):
    """PQ-5's order across the two logs, for one pq key fp. order: {log: {row: [(fp, index, where)]}}, the
    approval_pqs (and approval_pq_news) of each row; bind: {log: {row: the row of the other log its decision binds}}
    (a growth decision's lock_row, a roles statement's growth_row; none for a change, or a binding to an empty log);
    counts: {log: rows}. Returns {log: [the largest index of fp on a row known to stand at or before each row, -1 if
    none]}: a row's own log's earlier rows, the other log's rows at or before the row it binds, and so on through
    those. The bindings point back, so a few passes settle it; a set that does not settle (bindings that loop, which
    ROLE-6 and ROLE-8 refuse) stops after a bounded number of passes."""
    other = {"lock": "growth", "growth": "lock"}
    m = {log: [-1] * counts.get(log, 0) for log in ("lock", "growth")}
    for _ in range(64):
        changed = False
        for log in ("lock", "growth"):
            cur, ml, mo = -1, m[log], m[other[log]]
            for i in range(len(ml)):
                v = cur
                for f, idx, _w in order[log].get(i, ()):
                    if f == fp and idx > v:
                        v = idx
                b = bind[log].get(i)
                if b is not None and 0 <= b < len(mo) and mo[b] > v:
                    v = mo[b]
                if v != ml[i]:
                    ml[i], changed = v, True
                cur = v
        if not changed:
            break
    return m


def before_max(m, bind, log, i):
    """The largest index of the key on a row known to come before row i of log (pq_maxima's m), -1 if none."""
    other = {"lock": "growth", "growth": "lock"}[log]
    v = m[log][i - 1] if i > 0 else -1
    b = bind[log].get(i)
    if b is not None and 0 <= b < len(m[other]):
        v = max(v, m[other][b])
    return v


def order_problems(order, bind, counts):
    """PQ-5's order half: [(log, row, where, why)] for every approval_pq whose index does not rise past every index
    of its key on a row known to come before its row (pq_maxima). An index equal to one before is a reuse, which
    index_problem reports, so it is not reported again here."""
    out = []
    fps = {f for log in order for es in order[log].values() for f, _i, _w in es}
    for fp in sorted(fps):
        m = pq_maxima(order, bind, counts, fp)
        for log in ("lock", "growth"):
            for i in sorted(order[log]):
                for f, idx, where in order[log][i]:
                    if f != fp:
                        continue
                    b = before_max(m, bind, log, i)
                    if idx < b:
                        out.append((log, i, where, "its signature by the pq key %s uses index %d, below the index %d "
                                    "of the same key on a row that comes before it (in its log, or at or before the "
                                    "row of the other log its decision names, and so on): a pq key's indices rise"
                                    % (label(PQ_KIND, fp), idx, b)))
    return out
