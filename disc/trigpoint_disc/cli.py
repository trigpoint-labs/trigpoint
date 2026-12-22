# SPDX-License-Identifier: Apache-2.0
"""trigpoint-disc: make, grow, export and import a disc.

    trigpoint-disc keygen DIR --disc ID [--kind ed25519|es256]
                                         write owner.key and log.key (private: keep them safe, and keep the owner key
                                         off the machine the agent runs on), and the owner's public key to hand out:
                                         owner.vkey (ed25519) or owner.pub (es256)
    trigpoint-disc keygen --disc ID --out NAME [--role owner|approver|log] [--kind ed25519|es256] [--custody WORD]
                                         write one key: NAME.key (mode 0600) and NAME.vkey or NAME.pub, and with
                                         --custody its key entry NAME.entry.json (for --approver, roles
                                         --add-approver), declaring how it is held
    trigpoint-disc keygen --entry-for KEY --custody WORD --out NAME
                                         make no key: write NAME.entry.json, the key entry of a key you have
                                         already (its .vkey or .pub file), declaring how it is held
    trigpoint-disc init PLACE --disc ID --owner-key F --log-key F --paper NAME=FILE... --caps F.json
                        --reflection F.json --harness NAME=DIGEST --brain NAME=DIGEST [--approver KEY]...
                        [--custody owner=WORD] [--custody log=WORD]
    trigpoint-disc append PLACE --type T --data JSON [--log record]
    trigpoint-disc seal PLACE --harness NAME=DIGEST --brain NAME=DIGEST
    trigpoint-disc change PLACE --paper NAME (--file F | --remove) APPROVAL [--growth ID] [--note TEXT]
    trigpoint-disc caps PLACE --file F.json APPROVAL [--growth ID] [--note TEXT]
    trigpoint-disc reflection PLACE --file F.json APPROVAL [--note TEXT]
    trigpoint-disc witnesses PLACE (--witness VKEY... | --none) APPROVAL [--note TEXT]
    trigpoint-disc roles PLACE [--add-owner KEY]... [--remove-owner FP]... [--add-approver KEY]...
                         [--remove-approver FP]... [--log KEY] APPROVAL
                         (FP: a key's fingerprint, <kind>:sha256:<hex> as trigpoint-verify --detail's key:
                         lines and keygen print it, or sha256:<hex>; or the key, or a file holding it)
    trigpoint-disc propose PLACE --id ID --file F --target paper:NAME|caps [--via reflection]
    trigpoint-disc decide PLACE --id ID (--accept | --decline --reason TEXT [--line TEXT]) APPROVAL
    trigpoint-disc decision WHAT PLACE ... [--out F]
                                                print the decision object a command would record, and its hash H, for
                                                a signer elsewhere (WHAT: change, caps, reflection, witnesses, roles,
                                                decide, with that command's options and no APPROVAL), or write it to
                                                a new file F, made only if the decision is made
    trigpoint-disc approve DECISION.json --key F [--out F] [--place PLACE]
                                                sign a printed decision with a key file, as a second device would,
                                                and write the approval file: it signs the hash it computes from the
                                                decision object, shows what it approves first, and with --place
                                                checks the decision against that place before it signs
    trigpoint-disc checkpoint PLACE --log-key F [--former-log-key F]
    trigpoint-disc sign PLACE --log-key F [--former-log-key F]
    trigpoint-disc export PLACE OUT [--public --log-key F] [--force]
    trigpoint-disc import FILE PLACE [--owner KEY] [--witness VKEY]... [--known F]... [--refusal F]...

APPROVAL is one of:
    --owner-key F       a key file on this machine (Ed25519 or es256) that the roles in force name as an approver
                        (or, for roles, as an owner): the decision is made and approved here
    --approval F.json   an approval made elsewhere (a phone, another machine): one JSON object holding the decision
                        (as trigpoint-disc decision printed it) and the approval, recorded exactly as given
Every command that records a decision checks it as the checker will (the decision says what the row does, it has
not expired, its nonce is new, and the approval holds, by a key the roles in force authorise) and writes nothing if
it does not. No command records an approval by the log key, or turns an approval into another key's. approve
signs H, the hash it computes itself from the decision object (a file whose h or challenge is not that hash is
refused), and first shows what it approves; it refuses the log key and every key the decision file's roles facts do
not name, so without --place it is only as good as that file. With --place PLACE it checks the decision against that
place first (for this disc, at its place now, its target and before_sha256 as the place holds them, unexpired, its
nonce new) and judges the key by the roles there (SPEC.md APR-16).

--custody declares how a key is held (SPEC.md KEY-2): self_held, platform_held, kms, hsm, threshold or
session_delegated. It is written in the roles statement; a checker prints it and cannot check it.

append writes a row of any type you name (a row type: lowercase letters, digits, _ . and -, starting with a
letter), with --data a JSON object of your own (integers only, no fractions), except the rows whose types the format
gives a meaning: an agent disc's seal rows (write them with seal), the lock log's roles and change rows (roles,
change, caps, reflection, witnesses) and the growth log's propose, accept and decline rows (propose, decide). Every
writing command refuses, before it writes anything, a row the checker would refuse (exit 1, one line naming the
rule).

Exit status: 0 when the command did what it was asked; 1 when it refused, by a rule of the format, which its one
line names (SPEC.md), and wrote nothing; 2 when it could not run: arguments it cannot use, an input it cannot read
(a file that is not there, a place that holds no disc, a key file that holds no key it reads), or a write the
system refused. A decision's expiry is checked against the row's time (this machine's clock, or --time): it binds
an honest writer, and no check of a disc can hold the holder of the log key to it (SPEC.md section 16).

Every command that writes rows (init, append, seal, change, caps, reflection, witnesses, roles, propose, decide),
and decision, takes --time (a disc time) to write rows (or date a decision) with a given time instead of now; the
others write no row and take no --time.
To check a disc, use trigpoint-verify. A place fails it between a write (append, seal, change, caps, reflection,
witnesses, roles, propose, decide) and the next checkpoint and sign; each of those commands says so on standard
error.

After a roles statement names a new log key, and until that key has signed a manifest, no command but checkpoint
and sign writes in the place (exit 1, SPEC.md ROLE-7), and those two need --former-log-key F, the log key the change
replaced, from your own records: its .vkey, the key itself, or its log.key file (a place whose manifest is not signed
by that key is refused, exit 1). Once the new key has signed a manifest, --former-log-key is refused (exit 2):
give it only in that window, never by habit.

export exits 0 when it wrote the file, 1 when the place fails a check (it prints the checker's fails: lines and writes
nothing), and 2 for anything that is not a result about the disc (a place it cannot find or read, arguments it
cannot use, a file it cannot write, a file already at OUT without --force, an OUT inside a place). No command writes
a key, an export or a new place inside a place (exit 2), and none writes in a place imported from a public export
(exit 1). Every command that writes in a place first refuses a place holding a link, a FIFO, a socket, a device or
a hard link anywhere in it (exit 1, naming SPEC.md MEM-6; nothing is read through it, opened or written), and stops
at a log it cannot read (exit 2, naming the log and the row); sign also refuses a place holding a stray file, a key
file or an empty folder, exit 1, and signs nothing. A file named as an input that is a FIFO, a socket or a device
is refused at once (exit 2).
import exits as trigpoint-verify does (SPEC.md VER-8, IMP-1): 0 when it wrote the place; 1 only when the export fails
a check (fails: a path twice, or a file where a member needs a folder, among them); 3 when it conflicts with a pin
you gave (diverged); and 2 for anything that is not a result about the disc: a pin or argument it cannot use
(--owner given more than once among them), an export it cannot read, a target folder that is not empty (or the
folder you are in, or one in a folder that does not exist), two paths that differ only in case (which a file
system that ignores case cannot write), a place it cannot write, a disk that fills. It writes nothing unless it
exits 0.
"""
import argparse
import errno
import json
import os
import re
import sys

from . import __version__
from ._args import parse_subcommand_args
from . import check as checker
from . import approval as A
from . import ed25519, fmt, jcs, note, p256_sign, place, safeio
from . import roles as R
from .verify import Once, once_each, one_line, os_words, pin_file, pin_text, quiet_pipe
from .verify import _UNSAFE as UNSAFE


def _seed(path):
    """A log key file (an Ed25519 signer key): its 32-byte seed. Only init, checkpoint, sign and a public export read
    one, and none of them makes an approval with it. A file that holds no such key is an argument this command
    cannot use (exit 2), not a refusal by a rule of the format."""
    try:
        text = safeio.read_input(path).decode("ascii")
        s = note.Signer.from_skey(text)
    except (UnicodeDecodeError, note.NoteError) as e:
        raise checker.UsageError("--log-key %s holds no log key (an Ed25519 signer key, as keygen writes log.key): %s"
                                 % (one_line(path), e if isinstance(e, note.NoteError) else "it is not ASCII text")) \
            from None
    if s.alg != note.ALG_ED25519:
        raise checker.UsageError("--log-key %s is a witness's key (type %#04x), not a log key" % (one_line(path),
                                                                                                 s.alg))
    return s.seed


def _place(path):
    """The place a command reads and writes: a folder holding a disc. A path that names no folder, or a folder that
    holds no disc, is an argument the command cannot use (exit 2), and nothing is written."""
    why = place.place_problem(path, one_line)
    if why:
        raise NoResult(why)
    return place.Place(path)


def _pair(s, what):
    name, sep, val = s.partition("=")
    if not sep or not name:
        raise checker.UsageError("%s %s is not NAME=VALUE" % (what, one_line(s)[:120]))
    return name, val


def _fingerprint(s, what):
    name, val = _pair(s, what)
    if fmt.is_digest(val):
        return {"name": name, "sha256": val}
    if os.path.isfile(val):
        return {"name": name, "sha256": fmt.digest(safeio.read_input(val))}
    raise checker.UsageError("%s: %s is neither a digest (sha256:<64 hex digits>) nor a file" % (what,
                                                                                               one_line(val)[:120]))


def _json_file(path):
    return jcs.loads(_read(path), ints_only=True)


def _read(path):
    """A file named on the command line (a paper's text, a JSON file, an approval, a key): a FIFO, a socket or a
    device is refused at once (exit 2), so no command blocks on one (safeio.read_input)."""
    return safeio.read_input(path)


def _create_only(paths_texts, modes):
    """Write each (path, text) only where no file is, all or none: checked first, and a file made is removed if a
    later one cannot be written. Each is made in its folder by that folder's descriptor, never through a link at its
    path and never over a file (safeio.write_output)."""
    for path, _ in paths_texts:
        if os.path.lexists(path):
            raise FileExistsError(errno.EEXIST, "a file is already there, and keygen never writes over one", path)
    made = []
    try:
        for (path, text), mode in zip(paths_texts, modes):
            safeio.write_output(path, text.encode("utf-8"), mode)
            made.append(path)
    except BaseException:
        for path in made:
            try:
                root, name = safeio.output_root(path)
                root.remove(name)
            except OSError:
                pass
        raise


def _key_texts(disc, role, kind, custody=None):
    """(private key text, public key text, public file suffix, label, key entry text) for a new key. An Ed25519 key is
    a signer key and a verifier key named trigpoint/<disc>/<role>; an es256 key is the es256 key file and
    es256:<base64 of the point> (the form --owner and roles --add-approver read). label: <kind>:sha256:<hex>, the
    key's fingerprint as every command that takes one reads it (trigpoint-verify --detail prints it on its key:
    lines). The key entry (SPEC.md section 9.4) is the JSON object --approver and roles --add-approver take, with
    custody in it when one is given (KEY-2)."""
    if kind == "es256":
        while True:
            priv = int.from_bytes(os.urandom(32), "big")
            if 1 <= priv < p256_sign._n:
                break
        pub = p256_sign.public_key(priv)
        key = R.Key("es256", pub, custody=custody)
        return (R.es256_key_text(priv), "es256:%s\n" % note.b64encode(pub), ".pub",
                R.label("es256", A.fingerprint("es256", pub)), _json_text(key.entry()) + "\n")
    s = note.Signer("trigpoint/%s/%s" % (disc, role), os.urandom(32))
    key = R.Key("ed25519", s.public, custody=custody)
    return (s.skey() + "\n", note.Verifier(s.name, s.public).vkey() + "\n", ".vkey",
            R.label("ed25519", A.fingerprint("ed25519", s.public)), _json_text(key.entry()) + "\n")


def cmd_keygen(a):
    if a.entry_for is not None:
        # a key entry for a key that exists already (made without --custody, say, or on another device): no key is
        # made, so --disc, --role, --kind and DIR have nothing to name
        given = [o for o, v in (("DIR", a.dir), ("--disc", a.disc), ("--role", a.role), ("--kind", a.kind)) if v]
        if given:
            raise checker.UsageError("keygen --entry-for makes no key, so it takes no %s: give --entry-for KEY "
                                     "--custody WORD --out NAME" % " or ".join(given))
        if not a.out or a.custody is None:
            raise checker.UsageError("keygen --entry-for KEY needs --custody WORD and --out NAME: it writes "
                                     "NAME.entry.json, the key's entry with its custody")
        if a.custody not in fmt.CUSTODY:
            raise checker.UsageError("--custody %s is not a custody word: %s (SPEC.md KEY-2)"
                                     % (one_line(a.custody)[:60], ", ".join(fmt.CUSTODY)))
        key = _key_arg(a.entry_for, "--entry-for")
        key.custody = a.custody
        _outside_places(a.out + ".entry.json", "keygen --out")
        _create_only([(a.out + ".entry.json", _json_text(key.entry()) + "\n")], [0o644])
        print("key entry for %s, with custody %s (for --approver or roles --add-approver): %s.entry.json"
              % (key.label, a.custody, one_line(a.out)))
        return
    if a.disc is None:
        raise checker.UsageError("keygen needs --disc ID, the disc id the keys are named for")
    a.role, a.kind = a.role or "owner", a.kind or "ed25519"
    if not fmt.DISC_ID.fullmatch(a.disc):
        raise checker.UsageError("--disc %s is not a disc id (lowercase letters, digits and -, 1 to 64, starting and "
                                 "ending with a letter or digit)" % one_line(a.disc)[:120])
    if a.out:
        if a.dir:
            raise checker.UsageError("keygen takes DIR or --out NAME, not both")
        if a.role == "log" and a.kind != "ed25519":
            raise checker.UsageError("a log key signs checkpoints and the manifest as signed notes: it is an "
                                     "Ed25519 key (--kind ed25519)")
        if a.custody is not None and a.custody not in fmt.CUSTODY:
            raise checker.UsageError("--custody %s is not a custody word: %s (SPEC.md KEY-2)"
                                     % (one_line(a.custody)[:60], ", ".join(fmt.CUSTODY)))
        _outside_places(a.out + ".key", "keygen --out")
        priv, pub, suffix, lab, entry = _key_texts(a.disc, a.role, a.kind, a.custody)
        files = [(a.out + ".key", priv), (a.out + suffix, pub)]
        if a.custody is not None:
            files.append((a.out + ".entry.json", entry))
        _create_only(files, [0o600, 0o644, 0o644])
        print("%s key (%s): %s.key (private: keep it safe); public key: %s%s" % (a.role, a.kind, one_line(a.out),
                                                                                 one_line(a.out), suffix))
        print(pub.strip())
        print("fingerprint: %s" % lab)
        if a.custody is not None:
            print("key entry, with custody %s (for --approver or roles --add-approver): %s.entry.json"
                  % (a.custody, one_line(a.out)))
        return
    if a.custody is not None:
        raise checker.UsageError("--custody goes with --out: for keygen DIR, give init --custody owner=WORD and "
                                 "--custody log=WORD")
    if not a.dir:
        raise checker.UsageError("keygen needs DIR, or --out NAME")
    _outside_places(os.path.join(a.dir, "owner.key"), "keygen DIR")
    opriv, opub, suffix, olab, _ = _key_texts(a.disc, "owner", a.kind)
    lpriv, _, _, llab, _ = _key_texts(a.disc, "log", "ed25519")
    files = [(os.path.join(a.dir, "owner.key"), opriv), (os.path.join(a.dir, "owner" + suffix), opub),
             (os.path.join(a.dir, "log.key"), lpriv)]
    for path, _ in files:                   # every file is checked before any is written: all three, or none
        if os.path.lexists(path):
            raise FileExistsError(errno.EEXIST, "a file is already there, and keygen never writes over one", path)
    made_dir = not os.path.lexists(a.dir)
    os.makedirs(a.dir, mode=0o700, exist_ok=True)
    try:
        _create_only(files, [0o600, 0o644, 0o600])
    except BaseException:
        if made_dir:
            try:
                os.rmdir(a.dir)
            except OSError:
                pass
        raise
    print("owner key (%s): %s (private: keep it on your own machine, not the agent's); fingerprint %s"
          % (a.kind, one_line(files[0][0]), olab))
    print("log key (ed25519): %s (private: it sits beside the agent; it signs checkpoints and the manifest, and never approves); "
          "fingerprint %s" % (one_line(files[2][0]), llab))
    print("owner public key, to give to people who check this disc (--owner), also in %s:" % one_line(files[1][0]))
    print(opub.strip())


# A writing command leaves the place failing trigpoint-verify until its checkpoints and manifest are signed again:
# each says so in one line on standard error, and its exit status is unchanged.
NEXT_CHECKPOINT = ("next: trigpoint-disc checkpoint, then trigpoint-disc sign (until both, the place fails "
                   "trigpoint-verify)")
NEXT_SIGN = "next: trigpoint-disc sign (until then, the place fails trigpoint-verify)"


def _outside_places(path, what):
    """An output path inside a place (a folder holding a disc) is an argument the command cannot use (exit 2): what
    it wrote there would be a stray file the checker refuses (MEM-2), and a key file a private key's mark (MEM-5)."""
    why = place.output_problem(path, what, one_line)
    if why:
        raise checker.UsageError(why)


def _next(text=NEXT_CHECKPOINT):
    print(text, file=sys.stderr)


def _approval(a):
    """The approval source a recording command was given: a key file here (--owner-key) or an approval file made
    elsewhere (--approval), or, under trigpoint-disc decision, a Propose (no approval: the decision is printed)."""
    if getattr(a, "propose", None) is not None:
        return a.propose
    if a.owner_key:
        return _local_key(a.owner_key, "--owner-key")
    try:
        return R.Given.from_json(_read(a.approval))
    except ValueError as e:
        raise place.DiscError("--approval %s: %s: nothing was written" % (one_line(a.approval), e)) from None


def _local_key(path, what, nothing="nothing was written"):
    """A key file to approve with (LocalKey). A witness's key is refused by rule (APR-16: exit 1); a file that holds
    no key this command reads is an argument it cannot use (exit 2); a file it cannot open, too (OSError, exit 2)."""
    try:
        text = _read(path).decode("ascii")
        return R.LocalKey.from_text(text)
    except R.KeyRefused as e:
        raise place.DiscError("%s %s: %s: %s" % (what, one_line(path), e, nothing)) from None
    except (ValueError, UnicodeDecodeError) as e:
        raise checker.UsageError("%s %s holds no key this command reads: %s" % (
            what, one_line(path), e if not isinstance(e, UnicodeDecodeError) else "it is not ASCII text")) from None


def _key_arg(s, what):
    """A key for a roles statement: a key literal (VER-7's forms, a fingerprint aside), or a file holding one or a
    key entry (JSON; the only form that names a webauthn-es256 registration)."""
    text = s if checker.key_form(s) else None
    if text is None:
        if not os.path.isfile(s):
            raise checker.UsageError("%s %s is neither a key nor a file" % (what, one_line(s)))
        text = _read(s).decode("utf-8")
    try:
        return R.key_from_spec(text)
    except (ValueError, R.KeyProblem) as e:
        raise checker.UsageError("%s %s: %s" % (what, one_line(s), e)) from None


def cmd_init(a):
    _outside_places(a.place, "init PLACE")
    pairs = [_pair(spec, "--paper") for spec in a.paper]
    names = [n for n, _ in pairs]
    for name in names:
        if names.count(name) > 1:          # before any file is read
            raise checker.UsageError("--paper %s was given more than once: each paper once, and none is dropped "
                                     "unseen" % one_line(name))
    custody = {}
    for spec in a.custody:
        role, word = _pair(spec, "--custody")
        if role in custody:
            raise checker.UsageError("--custody %s was given more than once: each key once, and none is dropped "
                                     "unseen" % one_line(role))
        custody[role] = word
    custody = custody or None
    approvers = [_key_arg(k, "--approver") for k in a.approver]
    papers = {name: _read(path) for name, path in pairs}
    owner = _local_key(a.owner_key, "--owner-key")
    place.Place.create(a.place, a.disc, owner, _seed(a.log_key), papers, _json_file(a.caps),
                       _json_file(a.reflection), _fingerprint(a.harness, "--harness"),
                       _fingerprint(a.brain, "--brain"), a.time or fmt.now(), custody=custody, approvers=approvers)
    print("made disc %s in %s" % (a.disc, one_line(a.place)))


def cmd_append(a):
    try:
        data = jcs.loads(a.data.encode("utf-8", "surrogatepass"), ints_only=True)
    except jcs.JCSError as e:
        raise place.DiscError("--data is not JSON the format accepts in a row: %s (SPEC.md %s): nothing was written"
                              % (e, e.rule or "ROW-1")) from None
    seq = _place(a.place).append(a.log, a.type, data, a.time)
    print("%s row %d" % (a.log, seq))
    _next()


def cmd_seal(a):
    seq = _place(a.place).seal(_fingerprint(a.harness, "--harness"), _fingerprint(a.brain, "--brain"), a.time)
    print("record row %d (seal)" % seq)
    _next()


def _recorded(log, seq):
    print("%s row %d" % (log, seq))
    _next()


def cmd_change(a):
    content = None if a.remove else _read(a.file)
    _recorded("lock", _place(a.place).change_paper(a.paper, content, _approval(a), a.time, a.growth, a.note))


def cmd_caps(a):
    _recorded("lock", _place(a.place).change_caps(_json_file(a.file), _approval(a), a.time, a.growth, a.note))


def cmd_reflection(a):
    _recorded("lock", _place(a.place).change_reflection(_json_file(a.file), _approval(a), a.time, a.note))


def cmd_witnesses(a):
    ws = None if a.none else [checker._parse_named_witness(pin_text(w, "--witness")) for w in a.witness]
    if not a.none and not ws:
        raise checker.UsageError("witnesses needs --witness VKEY (one or more), or --none")
    _recorded("lock", _place(a.place).change_witnesses(ws, _approval(a), a.time, a.note))


def _fp_arg(s, what):
    """--remove-owner and --remove-approver: a key, named in any form the tools print it or take it: its fingerprint
    (sha256:<hex>, or <kind>:sha256:<hex> as trigpoint-verify's key: lines, keygen and approve print it), a key
    literal (--add-owner's forms), or a file holding one of these, a key entry, or a key file (keygen's NAME.key,
    NAME.vkey or NAME.pub). Returns (kind or None, fingerprint)."""
    m = R.FINGERPRINT_ARG.fullmatch(s.strip())
    if m:
        return m.group(1), m.group(2)
    if checker.key_form(s):
        text = s
    elif os.path.isfile(s):
        try:
            text = _read(s).decode("utf-8").strip()
        except UnicodeDecodeError:
            raise checker.UsageError("%s %s: the file is not UTF-8 text, so it names no key" % (what, one_line(s))) \
                from None
        m = R.FINGERPRINT_ARG.fullmatch(text)
        if m:
            return m.group(1), m.group(2)
        try:
            k = R.LocalKey.from_text(text) if not checker.key_form(text) and not text.startswith("{") else None
        except ValueError:
            k = None
        if k is not None:
            return k.kind, k.fingerprint
    else:
        raise checker.UsageError("%s %s is not a key's fingerprint (sha256:<64 hex digits>, or <kind>:sha256:<64 hex "
                                 "digits> as trigpoint-verify's key: lines print it), a key, or a file holding one"
                                 % (what, one_line(s)[:120]))
    try:
        k = R.key_from_spec(text)
    except (ValueError, R.KeyProblem) as e:
        raise checker.UsageError("%s %s: %s" % (what, one_line(s)[:120], e)) from None
    return k.kind, k.fingerprint


def _pq_key_entry(key, what="--pq-key"):
    """A pq key entry from hss-sha256-h10x2:<base64>, a key entry (JSON), or a file holding either."""
    text = key if key.startswith((R.PQ_KIND + ":", "{")) else _read(key).decode("utf-8", "replace").strip()
    try:
        if text.startswith("{"):
            return jcs.loads(text.encode("utf-8"), ints_only=True)
        if text.startswith(R.PQ_KIND + ":"):
            return R.PQKey(note.b64decode(text[len(R.PQ_KIND) + 1:], canonical=True)).entry()
    except (ValueError, jcs.JCSError, note.NoteError) as e:
        raise checker.UsageError("%s: %s (SPEC.md PQ-1)" % (what, e)) from None
    raise checker.UsageError("%s: not %s:<base64> or a key entry (SPEC.md PQ-1)" % (what, R.PQ_KIND))


def _pq_arg(key, required_for, current=None):
    """roles --pq-key and --pq-required-for as a roles.PQ (SPEC.md section 3.3.1), or None when neither is given.
    --pq-required-for alone restates the current pq key (current, the data of the roles in force) with new items."""
    if key is None:
        if required_for is None:
            return None
        if not isinstance(current, dict) or "pq" not in current:
            raise checker.UsageError("--pq-required-for alone changes the items of the pq key in force, and the roles "
                                     "in force name none: give --pq-key too")
        entry = current["pq"]["key"]
    else:
        entry = _pq_key_entry(key)
    value = {"key": entry}
    if required_for is not None:
        value["required_for"] = required_for.split(",")
    try:
        return R.parse_pq(value, "--pq-key")
    except R.KeyProblem as e:
        raise checker.UsageError("--pq-key: %s (SPEC.md %s)" % (e, e.must)) from None


def cmd_add_pq(a):
    """Put an HSS signature made elsewhere into an approval file, as approval_pq (or, --new, approval_pq_new), after
    checking it over H, which this computes from the file's decision (SPEC.md PQ-2, PQ-4, PQ-7). It never signs."""
    try:
        obj = jcs.loads(_read(a.file), ints_only=True)
    except jcs.JCSError as e:
        raise place.DiscError("%s is not JSON the format accepts: %s" % (one_line(a.file), e)) from None
    if not isinstance(obj, dict) or not isinstance(obj.get("decision"), dict):
        raise place.DiscError("%s holds no decision (an approval file, as trigpoint-disc approve writes it, or a "
                              "decision file) (SPEC.md APR-10)" % one_line(a.file))
    name = "approval_pq_new" if a.new else "approval_pq"
    if name in obj:
        raise place.DiscError("%s already holds an %s: nothing was written" % (one_line(a.file), name))
    try:
        pq = R.parse_pq({"key": _pq_key_entry(a.pq_key)}, "--pq-key")
    except R.KeyProblem as e:
        raise checker.UsageError("--pq-key: %s (SPEC.md %s)" % (e, e.must)) from None
    facts = obj.get("roles") if isinstance(obj.get("roles"), dict) else {}
    want = facts.get("pq_new_key" if a.new else "pq_key")
    if facts and want is None:
        raise place.DiscError("the decision file's roles facts name no %s for this decision, so it takes no %s "
                              "(SPEC.md %s): nothing was written" % ("new pq key" if a.new else "pq key", name,
                                                                     "PQ-7" if a.new else "PQ-4"))
    if isinstance(want, str) and want != pq.key.label:
        raise place.DiscError("--pq-key is the key %s, but the decision file names %s for %s (SPEC.md %s): nothing "
                              "was written" % (pq.key.label, one_line(want), name, "PQ-7" if a.new else "PQ-4"))
    sig = _read(a.sig)
    h = A.decision_hash(obj["decision"])
    appr = {"kind": R.PQ_KIND, "key": pq.key.fingerprint, "sig": note.b64encode(sig)}
    bad, index, sig = R.approval_pq_problem(appr, h, pq, name, "PQ-7" if a.new else "PQ-4")
    if bad == R.NOT_CHECKED:
        raise place.DiscError("this version does not check %s signatures: nothing was written" % R.PQ_KIND)
    if bad is not None:
        raise place.DiscError("the signature in %s is not an %s of this decision: %s (SPEC.md %s): nothing was "
                              "written" % (one_line(a.sig), name, bad[1], bad[0]))
    judged = _add_pq_place_check(a, obj["decision"], name, pq, index, sig) if a.place else False
    obj[name] = appr
    text = _json_text(obj) + "\n"
    if a.out:
        _outside_places(a.out, "add-pq --out")
        safeio.write_output(a.out, text.encode("utf-8"), 0o644)   # never over a file, never through a link
        print("wrote %s: the %s by the key %s, index %d" % (one_line(a.out), name, pq.key.label, index))
    else:
        sys.stdout.write(text)
    # what was not judged here (the one-time key is spent already: it signed before this command ran)
    print("note: %s%s; the index is judged in full (reuse, top leaf, order, the last leaf) only when the decision "
          "is recorded (SPEC.md PQ-5, PQ-6)" % (
              "the index was checked against %s as it stands" % one_line(a.place) if judged else
              "the index was not checked here (no --place)",
              "" if want is not None else "; the file names no roles facts, so the key was judged only against "
              "--pq-key, and whether the roles accept it only when the decision is recorded"), file=sys.stderr)


def _add_pq_place_check(a, decision, name, pq, index, sig):
    """add-pq --place: what the place as it stands can judge of the signature's key and index before the file goes
    on (PQ-4, PQ-5, PQ-6, PQ-7). The writer judges it all again when it records the decision. True when checked."""
    p = _place(a.place)
    item = decision.get("item")
    row_type = "roles" if item == "roles" else "change" if item == "change" else \
        ("decline" if decision.get("action") == "decline" else "accept") if isinstance(item, str) else None
    if row_type is None:
        raise place.DiscError("the decision's item names no row a decision approves (SPEC.md APR-10): nothing was "
                              "written")
    if not a.new:
        lr = decision.get("lock_row") if row_type in ("accept", "decline") else None
        force = p.roles_in_force(lr if isinstance(lr, str) else None) or {}
        cur = force.get("pq")
        if cur is None or cur.key.fingerprint != pq.key.fingerprint:
            raise place.DiscError("the roles at this decision's place in %s %s, not the key %s (SPEC.md PQ-4): "
                                  "nothing was written" % (one_line(a.place), "name the pq key " + cur.key.label
                                                          if cur is not None else "name no pq key", pq.key.label))
    state = p._pq_state()
    # a roles decision's approval_pq may use the last leaf only to replace the key, which the statement (not in this
    # file) says: judged when it is recorded
    replacing = row_type == "roles" and not a.new
    why = R.index_problem(state[0], pq.key.fingerprint, index, sig, replacing, row_type, name)
    why = why[0] if why else p._order_why(state, pq.key.fingerprint, "lock" if row_type in ("change", "roles")
                                          else "growth", p._binding(row_type, decision), index, name)
    if why is not None:
        raise place.DiscError("%s (SPEC.md %s): the one-time key at this index is spent already; nothing was written: "
                              "sign the decision again at an index the place has not used" % (why[1], why[0]))
    return True


def cmd_roles(a):
    p = _place(a.place)
    rr = p.roles_rows()
    if not rr:
        raise place.DiscError("the place has no roles statement to change (SPEC.md ROLE-3)")
    cur, _ = R.read_roles(rr[-1]["data"])
    lists = {"owners": dict(cur["owners"]), "approvers": dict(cur["approvers"])}
    for field, removes, adds in (("owners", a.remove_owner, a.add_owner),
                                 ("approvers", a.remove_approver, a.add_approver)):
        for spec in removes:
            kind, fp = _fp_arg(spec, "--remove-" + field[:-1])
            hit = [k for k in lists[field] if k[1] == fp and (kind is None or k[0] == kind)]
            if not hit:
                raise checker.UsageError(
                    "no %s in force has the fingerprint %s%s; %s in force: %s" % (
                        field[:-1], R.label(kind, fp) if kind else fp,
                        " (an earlier --remove of this command took it)" if any(
                            k[1] == fp and (kind is None or k[0] == kind) for k in cur[field]) else "",
                        field, ", ".join(R.label(*k) for k in sorted(lists[field])) or "none"))
            for k in hit:
                del lists[field][k]
        added = set()
        for spec in adds:
            k = _key_arg(spec, "--add-" + field[:-1])
            if k.id in added:
                raise checker.UsageError("--add-%s names the %s twice: give each key once, and none is dropped unseen"
                                         % (field[:-1], k.describe()))
            if k.id in lists[field]:
                raise checker.UsageError("the %s is already among the %s in force" % (k.describe(), field))
            added.add(k.id)
            lists[field][k.id] = k
    log_key = cur["log"] if a.log is None else _key_arg(a.log, "--log")
    if log_key.kind != "ed25519":
        raise checker.UsageError("--log: the log key is an Ed25519 key")
    pq = _pq_arg(a.pq_key, a.pq_required_for, rr[-1]["data"])
    if not (a.add_owner or a.remove_owner or a.add_approver or a.remove_approver or a.log or pq):
        raise checker.UsageError("roles needs a change: --add-owner, --remove-owner, --add-approver, "
                                 "--remove-approver, --log or --pq-key")
    seq = p.change_roles(log_key, list(lists["owners"].values()), list(lists["approvers"].values()), _approval(a),
                         a.time, pq=pq)
    _recorded("lock", seq)
    if a.log is not None:
        print("the log key is now %s: run trigpoint-disc checkpoint and sign with its key file" %
              log_key.label, file=sys.stderr)


def cmd_propose(a):
    seq = _place(a.place).propose(a.id, _read(a.file), a.target, a.time, a.via)
    print("growth row %d" % seq)
    _next()


def cmd_decide(a):
    # refusals by a rule (APR-10: what a growth decision's decision object holds), so exit 1, one line naming it
    if a.accept and (a.reason is not None or a.line is not None):
        raise place.DiscError("--reason and --line go with --decline: an accept's decision holds neither (SPEC.md "
                              "APR-10): nothing was written")
    if a.decline and a.reason is None and getattr(a, "propose", None) is None and not a.approval:
        raise checker.UsageError("--decline needs --reason: a decline's decision says why (SPEC.md APR-10)")
    if a.decline and a.reason == "":
        raise place.DiscError("--reason is empty: a decline's decision says why, in a reason that is not empty "
                              "(SPEC.md APR-10): nothing was written")
    _recorded("growth", _place(a.place).decide(a.id, a.accept, _approval(a), a.time, a.note, a.reason,
                                                    a.line))


DECIDERS = {"change": cmd_change, "caps": cmd_caps, "reflection": cmd_reflection, "witnesses": cmd_witnesses,
            "roles": cmd_roles, "decide": cmd_decide}


def cmd_decision(a):
    """Print the decision object the named command would record, and its hash, for a signer elsewhere (or, with
    --out, write it to a new file there, made only once the decision is made: a refused decision leaves no file).
    Writes nothing in the place."""
    if a.out:
        _outside_places(a.out, "decision --out")
        if os.path.lexists(a.out):
            raise FileExistsError(errno.EEXIST, "a file is already there, and decision never writes over one", a.out)
    issued = a.issued or a.time or fmt.now()
    expires = a.expires or R.later(issued, a.minutes)
    nonce = a.nonce or R.random_nonce()
    a.propose = R.Propose(issued, expires, nonce)
    a.owner_key = a.approval = None
    real = sys.stderr
    try:
        sys.stderr = open(os.devnull, "w")          # the recording command's own "next:" line is not this one's
        try:
            DECIDERS[a.what](a)
        finally:
            sys.stderr.close()
            sys.stderr = real
    except place.Proposed as e:
        h = A.decision_hash(e.decision)
        # beside the decision, what a signer needs to refuse a key it must not approve with (APR-16): the log key's
        # fingerprint, and the keys the roles at the decision's place authorise for it
        roles = {"log_key": e.log_keys, "may_approve": e.signers}
        if e.pq_key is not None:            # section 3.3.1: the pq key signs H too, as approval_pq (PQ-4)
            roles["pq_key"] = e.pq_key
        if e.pq_new_key is not None:        # and a new pq key, as approval_pq_new (PQ-7)
            roles["pq_new_key"] = e.pq_new_key
        text = _json_text({"decision": e.decision, "h": h.hex(), "challenge": A.b64url(h), "roles": roles})
        if a.out:
            safeio.write_output(a.out, (text + "\n").encode("utf-8"), 0o644)   # never over a file or a link
            print("wrote %s: the decision for %s, h %s" % (one_line(a.out), a.what, h.hex()))
        else:
            print(text)
        print("next: sign H (the 32 bytes of h) elsewhere with a key that roles.may_approve names (trigpoint-disc "
              "approve, or a WebAuthn assertion, which takes challenge as its challenge), put the approval in this object as \"approval\", "
              "and record it with the same command and --approval FILE, before its expires_at and before any other "
              "row is written to its log (a decision binds its place: one overtaken is made again)", file=sys.stderr)
        if e.pq_key is not None:
            print("next, too: the roles require an approval_pq: sign H with the pq key roles.pq_key names (an "
                  "hss-sha256-h10x2 signer, outside this program, which keeps its index) and put it in the same object "
                  "as \"approval_pq\" (trigpoint-disc add-pq) (SPEC.md PQ-4)", file=sys.stderr)
        if e.pq_new_key is not None:
            print("next, too: this statement names a new pq key: sign H with it as well and put that in as "
                  "\"approval_pq_new\" (trigpoint-disc add-pq --new) (SPEC.md PQ-7)", file=sys.stderr)
        return
    raise place.NotUsable("no decision was made")


def _json_text(obj):
    """A decision or approval file's JSON, as printed and written: every character a terminal would act on (a C1
    or bidirectional control, a Unicode line break, a lone surrogate) written as a JSON \\u escape, which the
    commands read back as the same character (JSON already escapes the C0 controls in its strings)."""
    text = json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False)
    return "".join("\\u%04x" % ord(c) if ord(c) >= 0x20 and ord(c) in UNSAFE else c for c in text)


def _approving_lines(decision, h, key, where):
    """What approve shows before it signs (standard error): what the decision does, for which disc, at which place,
    its times, H, the key and what it was checked against. Every value from the file is printed escaped."""
    def v(x):
        return one_line(x if isinstance(x, str) else jcs.dumps(x).decode("utf-8", "surrogatepass"))
    d = decision
    out = ["approving: %s %s, target %s" % (v(d["item"]), v(d["action"]), v(d["target"])),
           "  before_sha256 %s" % v(d["before_sha256"]),
           "  after_sha256 %s" % v(d["after_sha256"]),
           "  for the disc whose agent is %s, after row %s of its log" % (v(d["agent"]), v(d["after_row"]))]
    if "lock_row" in d:
        out.append("  as of lock row %s" % v(d["lock_row"]))
    if "growth_row" in d:
        out.append("  as of growth row %s" % v(d["growth_row"]))
    if "reason" in d:
        out.append("  reason %s; line %s" % (v(d["reason"]), v(d["line"])))
    out.append("  issued %s, expires %s" % (v(d["issued_at"]), v(d["expires_at"])))
    out.append("  h %s (computed here from the decision object), with the key %s" % (h.hex(), key.label))
    out.append("  " + where)
    return out


def cmd_approve(a):
    """Sign a decision file (as trigpoint-disc decision prints it) with a key file, as a second device would: the
    approval file it writes is recorded by the command that printed the decision, given --approval, which checks
    every rule (the key among other things: the roles in force must authorise it). It signs H, the hash it computes
    itself from the file's decision object (APR-1), never an h the file gives: a file whose h or challenge is not
    that hash is refused. The decision must be in form (APR-10). With --place, the decision is checked against that
    place first (Place.decision_facts), and the key against the roles there, not against the file's roles facts.
    What it approves is shown on standard error before it signs (SPEC.md APR-16)."""
    try:
        obj = jcs.loads(_read(a.decision), ints_only=True)
    except jcs.JCSError as e:
        raise place.DiscError("%s is not JSON the format accepts: %s (SPEC.md %s): nothing was signed"
                              % (one_line(a.decision), e, e.rule or "JCS-2")) from None
    if not isinstance(obj, dict) or not isinstance(obj.get("decision"), dict):
        raise place.DiscError("%s holds no decision object (as trigpoint-disc decision prints it) (SPEC.md APR-10): "
                              "nothing was signed" % one_line(a.decision))
    decision = obj["decision"]
    probs = R.form_problems(decision)
    if probs:
        rule, why = probs[0]
        raise place.DiscError("%s: %s (SPEC.md %s): a signing tool signs only a decision in form (APR-16): nothing "
                              "was signed" % (one_line(a.decision), why, rule))
    # H is computed here from the decision object, and the file's h and challenge, when it has them, must be it: a
    # file whose h is not its decision's hash was edited, or was made for another decision, and is not signed
    h = A.decision_hash(decision)
    if "h" in obj and obj["h"] != h.hex():
        raise place.DiscError("%s: its h is not the hash of its decision (%s), so the file was edited or made for "
                              "another decision (SPEC.md APR-1): nothing was signed" % (one_line(a.decision), h.hex()))
    if "challenge" in obj and obj["challenge"] != A.b64url(h):
        raise place.DiscError("%s: its challenge is not base64url of the hash of its decision (SPEC.md APR-8): "
                              "nothing was signed" % one_line(a.decision))
    roles = obj.get("roles")
    if not (isinstance(roles, dict) and isinstance(roles.get("log_key"), list) and
            isinstance(roles.get("may_approve"), list)):
        raise place.DiscError("%s holds no roles facts (log_key and may_approve, as trigpoint-disc decision writes "
                              "them beside the decision), so this command cannot tell the log key from an approver: "
                              "print the decision again with trigpoint-disc decision; nothing was signed (SPEC.md "
                              "APR-16)" % one_line(a.decision))
    if a.out:
        _outside_places(a.out, "approve --out")
    key = _local_key(a.key, "--key", "nothing was signed")    # refuses a witness's key (type 0x04) before anything is signed
    if a.place is not None:
        p = _place(a.place)
        allowed, log_fps = p.decision_facts(decision)
        facts = {"log_key": sorted(R.label("ed25519", f) for f in log_fps),
                 "may_approve": sorted("%s:%s" % k for k in allowed)}
        # the file's facts must be the place's: what the file says was printed for another place, or edited
        if sorted(x for x in roles["may_approve"] if isinstance(x, str)) != facts["may_approve"] or not \
                set(facts["log_key"]) <= set(x for x in roles["log_key"] if isinstance(x, str)):
            raise place.DiscError("%s: its roles facts are not those of the place %s (the log key there is %s, and "
                                  "the keys that may approve this decision there are %s), so the file was edited or "
                                  "made for another place (SPEC.md APR-16): nothing was signed"
                                  % (one_line(a.decision), one_line(a.place), ", ".join(facts["log_key"]),
                                     ", ".join(facts["may_approve"]) or "none"))
        log_keys, may = facts["log_key"] + [x for x in roles["log_key"] if isinstance(x, str)], facts["may_approve"]
        where = ("checked against the place %s: in form, for this disc, at its place now (after_row the last row of "
                 "its log), its target and before_sha256 as the place holds them, unexpired by this machine's clock, "
                 "its nonce new, and the key one the roles there authorise" % one_line(a.place))
    else:
        log_keys, may = roles["log_key"], roles["may_approve"]
        where = ("not checked against a place (give --place PLACE where the disc is at hand): the key is judged by "
                 "the file's roles facts, and the command that records the approval checks the rest")
    # judged by the key itself, never by its file's name: the log key, or a key the roles at the decision's place do
    # not authorise for it, is refused before anything is signed (APR-16)
    if key.kind == "ed25519" and (key.label in log_keys or key.fingerprint in log_keys):
        raise place.DiscError("--key %s is the disc's log key (%s): the log key signs checkpoints and the manifest, "
                              "and never approves a decision (SPEC.md ROLE-4, APR-16): nothing was signed"
                              % (one_line(a.key), key.label))
    if key.label not in may:
        names = [one_line(x) for x in may if isinstance(x, str)]
        # every key named whole, never cut mid-fingerprint, with a count past the first ten (round 14 stranger L2)
        shown_keys = ", ".join(names[:10]) + (" and %d more" % (len(names) - 10) if len(names) > 10 else "")
        scoped = ""
        if a.place is not None:
            appr = (p.roles_in_force() or {}).get("approvers", {})
            k = appr.get((key.kind, key.fingerprint))
            if k is not None and getattr(k, "scope", None):
                scoped = (" The key is an approver whose scope (%s) doesn't hold this decision (SPEC.md ROLE-9)."
                          % ", ".join(k.scope))
        raise place.DiscError("--key %s is the key %s, which the roles at this decision's place do not authorise "
                              "to approve it (they authorise %s) (SPEC.md APR-15, APR-16): nothing was signed.%s"
                              % (one_line(a.key), key.label, shown_keys or "no key", scoped))
    for line in _approving_lines(decision, h, key, where):
        print(line, file=sys.stderr)
    out = {"decision": decision, "approval": key.approve(h), "h": h.hex(), "challenge": A.b64url(h),
           "roles": roles}
    text = _json_text(out) + "\n"
    if a.out:
        safeio.write_output(a.out, text.encode("utf-8"), 0o644)   # never over a file, never through a link
        print("wrote %s: an approval by the key %s" % (one_line(a.out), key.label))
    else:
        sys.stdout.write(text)


def _former_log_key(path):
    """--former-log-key: the log key a change of log key replaced, as its holder has it from its own records (never
    from the place): its public key in any form roles --log takes (a .vkey file, the key itself, a key entry), or its
    own key file (log.key, as keygen wrote it; only its public key is taken from it). Returns the 32 bytes of the
    Ed25519 public key, or None when the option was not given. A file or text that holds no Ed25519 key is an argument
    this command cannot use (exit 2). Checked against the place in Place.signed_state (ROLE-7); given when the place's
    manifest is signed by the key in force, it is also an argument the command cannot use (exit 2)."""
    if path is None:
        return None
    if not checker.key_form(path) and os.path.isfile(path):
        try:
            text = _read(path).decode("ascii")
        except UnicodeDecodeError:
            raise checker.UsageError("--former-log-key %s: the file is not ASCII text, so it holds no log key"
                                     % one_line(path)) from None
        try:
            s = note.Signer.from_skey(text)
        except note.NoteError:
            s = None
        if s is not None:
            if s.alg != note.ALG_ED25519:
                raise checker.UsageError("--former-log-key %s is a witness's key (type %#04x), not a log key"
                                         % (one_line(path), s.alg))
            return s.public
    k = _key_arg(path, "--former-log-key")
    if k.kind != "ed25519":
        raise checker.UsageError("--former-log-key %s is %s: a log key is an Ed25519 key" % (one_line(path),
                                                                                             k.describe()))
    return k.public


def cmd_checkpoint(a):
    former = _former_log_key(a.former_log_key)
    for rel in _place(a.place).checkpoint(_seed(a.log_key), former_log_key=former) or [
            "(every log already has a checkpoint at its size)"]:
        print(rel)
    _next(NEXT_SIGN)


def cmd_sign(a):
    former = _former_log_key(a.former_log_key)
    _place(a.place).sign(_seed(a.log_key), former_log_key=former)
    print("signed %s" % one_line(os.path.join(a.place, "manifest.json")))


def cmd_offload(a):
    from . import rollover
    seed = _seed(a.log_key)
    cuts = {}
    for spec in a.log:
        name, k = _pair(spec, "--log")
        if not re.fullmatch(r"[0-9]{1,20}", k):
            raise checker.UsageError("--log %s: the cut is a whole number of rows (LOG=K)" % one_line(spec)[:120])
        if name in cuts:
            raise checker.UsageError("--log names log %s twice" % one_line(name)[:40])
        cuts[name] = int(k)
    _place(a.place)
    digest = rollover.write_archive(a.place, a.out, cuts, a.period, seed)
    print("wrote the archive %s: %s" % (one_line(a.out), digest))
    seq = rollover.write_offloaded_and_sign(a.place, a.out, a.walk, seed, a.time)
    print("record row %d: offloaded, naming it; checkpoints of %s and the record log, and the manifest, signed"
          % (seq, ", ".join(sorted(cuts))))
    print("the place still holds the archived rows: removing them (the drop) is the daemon's step, after it has "
          "copied the archive where the owner keeps them; trigpoint-verify %s --archive %s checks the two together"
          % (one_line(a.place), one_line(a.out)), file=sys.stderr)


def cmd_export(a):
    if a.public and not a.log_key:
        raise checker.UsageError("a public export is signed afresh by the log key: give --log-key")
    _place(a.place)
    data = place.export(a.place, a.out, a.public, _seed(a.log_key) if a.log_key else None, force=a.force)
    print("wrote %s (%d bytes)" % (one_line(a.out), len(data)))


class NoResult(Exception):
    """import stopped for a reason that is not a result about the disc: exit 2 (SPEC.md VER-8, IMP-1)."""


def cmd_import(a):
    _outside_places(a.place, "import PLACE")
    known = [pin_file(k, "--known") for k in a.known]
    refusals = [pin_file(r, "--refusal") for r in a.refusal]
    owner = pin_text(a.owner, "--owner") if a.owner is not None else None
    try:
        place.import_disc(a.file, a.place, owner=owner, witnesses=[pin_text(w, "--witness") for w in a.witness],
                          known=known, refusals=refusals)
    except place.Refused:
        raise                       # a result about the disc: fails (1) or diverged (3)
    except (place.DiscError, OSError) as e:
        # an export it cannot read, a target that is not an empty folder, paths it cannot write side by side, a
        # write refused or a disk that fills: no result about the disc, so exit 2, never the 1 of fails (VER-8)
        raise NoResult(e) from None
    print("imported into %s" % one_line(a.place))


TIME_FORMS = ("YYYY-MM-DDTHH:MM:SS.mmmZ, or YYYY-MM-DDTHH:MM:SSZ (the form trigpoint-verify prints times in), "
              "read as .000Z")


def _time(s):
    """--time, --issued, --expires: a disc time, YYYY-MM-DDTHH:MM:SS.mmmZ in ASCII digits (SPEC.md 1.2), or the same
    without milliseconds, YYYY-MM-DDTHH:MM:SSZ, the form trigpoint-verify prints a cosignature's time in, which is
    read as .000Z. Either way the value used is a disc time."""
    if len(s) == 20 and s.endswith("Z") and fmt.is_time(s[:19] + ".000Z"):
        return s[:19] + ".000Z"
    if not fmt.is_time(s):
        raise argparse.ArgumentTypeError("%r is not a time: give %s" % (s, TIME_FORMS))
    return s


OWNER_KEY_HELP = ("a key file on this machine (Ed25519 or es256) that the roles in force name as an approver (for "
                  "roles: as an owner); never the log key")
APPROVAL_HELP = "an approval made elsewhere: a JSON file holding the decision and the approval, recorded as given"


def _approval_args(p):
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--owner-key", help=OWNER_KEY_HELP)
    g.add_argument("--approval", help=APPROVAL_HELP)


def _opts_change(p):
    p.add_argument("--paper", required=True, help="the paper's name")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--file", help="the paper's new text")
    g.add_argument("--remove", action="store_true", help="remove the paper")
    p.add_argument("--growth", help="the accepted proposal this change carries out")
    p.add_argument("--note", help="a short note, kept in the change row")


def _opts_caps(p):
    p.add_argument("--file", required=True, help="a JSON file of the new caps")
    p.add_argument("--growth", help="the accepted proposal this change carries out")
    p.add_argument("--note", help="a short note, kept in the change row")


def _opts_reflection(p):
    p.add_argument("--file", required=True, help="a JSON file of the new reflection slot: trigger (thresholds on "
                                                 "new data: rows, runs, notable), min_gap_s, max_gap_s (0: no "
                                                 "ceiling), budget, lands_in")
    p.add_argument("--note", help="a short note, kept in the change row")


def _opts_witnesses(p):
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--witness", action="append", default=[], help="a witness's verifier key (type 0x04, or an "
                                                                  "ML-DSA-44 key, type 0x06, which this version names "
                                                                  "but does not check), or a file holding one; "
                                                                  "repeatable")
    g.add_argument("--none", action="store_true", help="name no witnesses")
    p.add_argument("--note", help="a short note, kept in the change row")


def _opts_roles(p):
    k = ("a key: the base64 of an Ed25519 key, an Ed25519 verifier key, es256:<base64 of the 65-byte point>, or a "
         "file holding one or a key entry (JSON; the form for a webauthn-es256 registration)")
    p.add_argument("--add-owner", action="append", default=[], help="add an owner: " + k)
    fp = ("by its fingerprint (<kind>:sha256:<hex>, as trigpoint-verify's key: lines and keygen print it, or "
          "sha256:<hex>), or the key, or a file holding it")
    p.add_argument("--remove-owner", action="append", default=[], help="remove an owner, " + fp)
    p.add_argument("--add-approver", action="append", default=[], help="add an approver: " + k)
    p.add_argument("--remove-approver", action="append", default=[], help="remove an approver, " + fp)
    p.add_argument("--log", help="a new log key (Ed25519): its base64, verifier key or a file holding one")
    p.add_argument("--pq-key", help="PREVIEW in v0.1, no format promise: set or replace the pq key (SPEC.md section "
                   "3.3.1): hss-sha256-h10x2:<base64 of the 60-byte HSS public key>, or a file holding it or its "
                   "key entry (JSON). Once set, never dropped, and every later roles statement needs an approval_pq "
                   "by it: if the pq key, or its "
                   "signer's record of the indices it used, is lost, the lock log is frozen for good. Keep its "
                   "private seed backed up, and its index record too; after a restore, sign only at a top-level "
                   "leaf never used (an index above every one ever handed out, at a new q1), never again at one. "
                   "The statement also needs approval_pq_new, the new key's signature of the same decision "
                   "(PQ-7), so it is made with trigpoint-disc decision and recorded with --approval")
    p.add_argument("--pq-required-for", help="PREVIEW in v0.1: the decision items that need an approval_pq, comma "
                   "separated, among change, roles, accept, decline, holding roles (default change,roles); alone, "
                   "it restates the pq key in force with these items")


def _opts_decide(p):
    p.add_argument("--id", required=True, help="the proposal id")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--accept", action="store_true", help="accept the proposal")
    g.add_argument("--decline", action="store_true", help="decline the proposal")
    p.add_argument("--reason", help="with --decline: why, in the owner's words (kept in the decision)")
    p.add_argument("--line", help="with --decline: the line the owner draws for later proposals (default empty)")
    p.add_argument("--note", help="a short note, kept in the growth row")


OPTS = {"change": (_opts_change, "change a paper, with an approval"),
        "caps": (_opts_caps, "change the caps, with an approval"),
        "reflection": (_opts_reflection, "change the reflection slot, with an approval"),
        "witnesses": (_opts_witnesses, "change the witnesses the disc names (informational), with an approval"),
        "roles": (_opts_roles, "change the roles statement: owners, approvers, log key, with an owner's approval"),
        "decide": (_opts_decide, "accept or decline a proposal, with an approval")}


def build_parser():
    ap = argparse.ArgumentParser(prog="trigpoint-disc", description="Make, grow, export and import a Trigpoint disc.",
                                 allow_abbrev=False)
    ap.add_argument("--version", action="version", version="trigpoint-disc " + __version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def sp(name, fn, helptext, under=sub, rows=True):
        """A subcommand; rows: it writes rows (or, for decision, dates a decision), so it takes --time. A command that
        writes no row takes no --time: an option it would not use is never taken and dropped unseen."""
        p = under.add_parser(name, help=helptext)
        p.set_defaults(fn=fn)
        if rows:
            p.add_argument("--time", type=_time, help="the time of the row it writes (%s); default now" % TIME_FORMS)
        return p

    place_help = "the place (a folder) holding the disc"
    p = sp("keygen", cmd_keygen, "write a new owner key and log key", rows=False)
    p.add_argument("dir", nargs="?", help="the folder to write owner.key, log.key and the owner's public key into")
    p.add_argument("--disc", help="the disc id the keys are named for (needed, but for --entry-for)")
    p.add_argument("--out", help="write one key instead: NAME.key (private, mode 0600) and NAME.vkey or NAME.pub")
    p.add_argument("--role", choices=["owner", "approver", "log"],
                   help="with --out: which key (default owner)")
    p.add_argument("--kind", choices=["ed25519", "es256"],
                   help="the owner's (or approver's) key kind: ed25519 (default) or es256 (ECDSA P-256; PREVIEW in "
                        "v0.1, no format promise)")
    p.add_argument("--entry-for", metavar="KEY",
                   help="make no key: write NAME.entry.json (--out NAME), the entry of a key you already have, with "
                        "--custody: KEY is its public key (a .vkey or .pub file, the key itself, or a key entry)")
    p.add_argument("--custody", help="with --out: also write NAME.entry.json, the key's entry for a roles statement "
                                     "(the form --approver and roles --add-approver take), declaring how the key is "
                                     "held: %s (declared, not checked; SPEC.md KEY-2)" % ", ".join(fmt.CUSTODY))
    p = sp("init", cmd_init, "make a new disc")
    p.add_argument("place", help="the folder to make the disc in")
    for k, h in (("--disc", "the disc id"),
                 ("--owner-key", "the owner's private key file (Ed25519 or es256): it approves the first roles "
                                 "statement and the first papers, caps and reflection slot"),
                 ("--log-key", "the log key's private key file"), ("--caps", "a JSON file of the caps"),
                 ("--reflection", "a JSON file of the reflection slot: trigger (thresholds on new data: rows, "
                                  "runs, notable), min_gap_s, max_gap_s (0: no ceiling), budget, lands_in"),
                 ("--harness", "NAME=DIGEST or NAME=FILE: the program that runs the agent"),
                 ("--brain", "NAME=DIGEST or NAME=FILE: the model, and how it is reached")):
        p.add_argument(k, required=True, help=h)
    p.add_argument("--paper", action="append", required=True, help="NAME=FILE, once per paper")
    p.add_argument("--approver", action="append", default=[],
                   help="register another approver beside the owner key (a key, or a file holding one or a key "
                        "entry); repeatable")
    p.add_argument("--custody", action="append", default=[],
                   help="owner=WORD or log=WORD: how that key is held (declared, not checked)")
    p = sp("append", cmd_append, "append a row to a log")
    p.add_argument("place", help=place_help)
    p.add_argument("--log", default="record", help="the log to append to (default record)")
    p.add_argument("--type", required=True, help="the row type, for example step (not seal: use seal)")
    p.add_argument("--data", required=True, help="a JSON object of your own (integers only)")
    p = sp("seal", cmd_seal, "append a seal row")
    p.add_argument("place", help=place_help)
    p.add_argument("--harness", required=True, help="NAME=DIGEST or NAME=FILE: the program that runs the agent")
    p.add_argument("--brain", required=True, help="NAME=DIGEST or NAME=FILE: the model, and how it is reached")
    for name in ("change", "caps", "reflection", "witnesses", "roles"):
        opts, helptext = OPTS[name]
        p = sp(name, DECIDERS[name], helptext)
        p.add_argument("place", help=place_help)
        opts(p)
        _approval_args(p)
    p = sp("propose", cmd_propose, "propose a change (the agent)")
    p.add_argument("place", help=place_help)
    p.add_argument("--id", required=True, help="the proposal id")
    p.add_argument("--file", required=True, help="the proposal's text")
    p.add_argument("--target", required=True, help="paper:NAME or caps: what the proposal would change")
    p.add_argument("--via", choices=list(fmt.VIA), help="reflection, for a proposal a reflection pass made (REFL-2); "
                                                        "walk, for one the record walk made (LESS-2)")
    p = sp("decide", cmd_decide, OPTS["decide"][1])
    p.add_argument("place", help=place_help)
    _opts_decide(p)
    _approval_args(p)
    p = sub.add_parser("decision", help="print the decision object a command would record, and its hash, for a "
                                        "signer elsewhere (writes nothing)")
    dsub = p.add_subparsers(dest="what", required=True)
    for name in ("change", "caps", "reflection", "witnesses", "roles", "decide"):
        opts, helptext = OPTS[name]
        q = sp(name, cmd_decision, "the decision for: " + helptext, under=dsub)
        q.add_argument("place", help=place_help)
        opts(q)
        q.add_argument("--issued", type=_time, help="the decision's issued_at (%s; default --time, else now)"
                       % TIME_FORMS)
        q.add_argument("--expires", type=_time, help="the decision's expires_at (%s; default --minutes after "
                       "issued)" % TIME_FORMS)
        q.add_argument("--minutes", type=_minutes, default=R.DEFAULT_MINUTES,
                       help="how long the decision is good for, if --expires is not given (default %d)"
                       % R.DEFAULT_MINUTES)
        q.add_argument("--nonce", help="the decision's nonce (default 16 random bytes, base64url)")
        q.add_argument("--out", help="write the decision file here (never over a file; nothing is written if the "
                                     "decision is refused); default standard output")
    p = sp("approve", cmd_approve, "sign a printed decision with a key file, as a second device would", rows=False)
    p.add_argument("decision", help="a decision file, as trigpoint-disc decision prints it")
    p.add_argument("--key", required=True, help="the approver's (or owner's) private key file: Ed25519 or es256")
    p.add_argument("--out", help="write the approval file here (never over a file); default standard output")
    p.add_argument("--place", help="the place the decision was made for, where it is at hand: the decision is checked "
                                   "against it, and the key against the roles there, before anything is signed")
    p = sp("add-pq", cmd_add_pq, "PREVIEW in v0.1, no format promise: put an HSS signature made elsewhere into an "
                                 "approval file, as approval_pq (or approval_pq_new), after checking it over the "
                                 "decision's hash; it never signs. It runs after the signature is made, so the one-time key is spent already: the index "
                                 "and the key are judged in full only when the decision is recorded (--place checks "
                                 "what the place shows now)",
           rows=False)
    p.description = "PREVIEW in v0.1: post-quantum approvals have no format promise in v0.1 (SPEC.md section 3.3.1)."
    p.add_argument("file", help="an approval file (or a decision file), as trigpoint-disc approve or decision writes it")
    p.add_argument("--sig", required=True, help="a file holding the raw 5,076-byte hss-sha256-h10x2 signature of H")
    p.add_argument("--pq-key", required=True, help="the pq key that made it: hss-sha256-h10x2:<base64>, or a file "
                                                   "holding it or its key entry")
    p.add_argument("--new", action="store_true", help="the signature is by the new pq key a roles statement names "
                                                      "(approval_pq_new, SPEC.md PQ-7)")
    p.add_argument("--place", help="the place the decision was made for: the key and the index are checked against "
                                   "it as it stands (reuse, top leaf, order, the last leaf), as far as the file "
                                   "shows; without it only the signature over H is checked")
    p.add_argument("--out", help="write the new approval file here (never over a file); default standard output")
    former_help = ("after a change of log key, until the new key has signed a manifest: the log key the change "
                   "replaced, from your own records (its .vkey, the key itself, or its log.key file); needed then "
                   "(SPEC.md ROLE-7); refused (exit 2) once the new key has signed a manifest")
    p = sp("checkpoint", cmd_checkpoint, "sign a checkpoint of every log that grew, with the log key", rows=False)
    p.add_argument("place", help=place_help)
    p.add_argument("--log-key", required=True, help="the log key's private key file")
    p.add_argument("--former-log-key", action=Once, help=former_help)
    p = sp("sign", cmd_sign, "sign the manifest for the place as it stands, with the log key", rows=False)
    p.add_argument("place", help=place_help)
    p.add_argument("--log-key", required=True, help="the log key's private key file")
    p.add_argument("--former-log-key", action=Once, help=former_help)
    p = sp("offload", cmd_offload, "PREVIEW in v0.1, no format promise: write an archive of the oldest rows of logs "
                                   "beside record, lock and growth, and the offloaded row naming it (the rows stay "
                                   "until the daemon drops them)")
    p.description = "PREVIEW in v0.1: rollover and archive discs have no format promise in v0.1 (SPEC.md section 9.5)."
    p.add_argument("place", help=place_help)
    p.add_argument("--log", action="append", required=True, help="LOG=K: archive log LOG's rows from its current cut "
                                                                  "to K (a checkpoint size); repeatable")
    p.add_argument("--period", required=True, help="the archive's period: YYYY-MM, the UTC month of the newest row "
                                                    "it archives, with -2, -3 if the month has more than one")
    p.add_argument("--walk", required=True, help="the digest of the record walk's row (sha256:...)")
    p.add_argument("--out", required=True, help="the folder to write the archive into: it must not exist, or be "
                                                "empty, and is not inside a place")
    p.add_argument("--log-key", required=True, help="the log key's private key file")
    p = sp("export", cmd_export, "write the disc as one file", rows=False)
    p.add_argument("place", help=place_help)
    p.add_argument("out", help="the export file to write")
    p.add_argument("--public", action="store_true", help="leave out papers and proposal texts (needs --log-key)")
    p.add_argument("--log-key", help="the log key's private key file (a public export is signed afresh)")
    p.add_argument("--force", action="store_true", help="replace a regular file already at OUT (without it, export "
                                                        "never writes over a file; with it, never over a link, a "
                                                        "FIFO, a socket, a device or a hard link)")
    p = sp("import", cmd_import, "check an export (with your pins, as trigpoint-verify does), then write it into "
                                 "an empty place", rows=False)
    p.add_argument("file", help="the export file to read")
    p.add_argument("place", help="the folder to write into: it must not exist, or be empty")
    p.add_argument("--owner", action=Once, help="the key you expect approved the disc's first roles statement (a "
                                                "key in any kind, or a file holding one); once")
    p.add_argument("--witness", action="append", default=[], help="a witness key you trust; repeatable")
    p.add_argument("--known", action="append", default=[], help="a checkpoint you held before; repeatable")
    p.add_argument("--refusal", action="append", default=[], help="a witness's refusal record; repeatable")
    return once_each(ap)


def _minutes(s):
    if not re.fullmatch(r"[0-9]{1,6}", s) or int(s) < 1:
        raise argparse.ArgumentTypeError("%r is not a whole number of minutes, 1 or more" % s)
    return int(s)


def main(argv=None):
    with quiet_pipe():          # a closed pipe ends the command quietly; the caller's handler is put back after
        return _main(argv)


def _main(argv):
    a = parse_subcommand_args(build_parser(), argv)     # positionals after options too, on 3.11 and 3.12
    try:
        a.fn(a)
    except place.Refused as e:
        # every line escaped as trigpoint-verify escapes its own (SPEC.md section 14): text from a hostile disc can
        # forge no line and send no terminal escape
        print("refused:", file=sys.stderr)
        for f in e.report.failures:
            print("  fails: %s" % one_line(f), file=sys.stderr)
        for d in e.report.diverged:
            print("  diverged: %s" % one_line(d), file=sys.stderr)
        # as trigpoint-verify exits (SPEC.md VER-8): 1 for fails, 3 for diverged; nothing was written either way
        return 3 if e.report.diverged and not e.report.failures else 1
    except (checker.UsageError, NoResult, place.NotUsable, OSError) as e:
        # an argument it cannot use, or an input it cannot read (a file not there, a place that holds no disc, a key
        # file that holds no key), or a write the system refused: no refusal by a rule of the format, so exit 2
        inner = e.args[0] if isinstance(e, NoResult) and e.args and isinstance(e.args[0], OSError) else e
        print("trigpoint-disc: %s" % one_line(os_words(inner)), file=sys.stderr)
        return 2
    except jcs.JCSError as e:
        # a JSON file (--caps, --file, --reflection) whose content the format refuses: a refusal naming the rule
        print("trigpoint-disc: the JSON given is not JSON the format accepts: %s (SPEC.md %s): nothing was written"
              % (one_line(e), e.rule or "JCS-2"), file=sys.stderr)
        return 1
    except place.DiscError as e:
        # a refusal: what was asked would break a rule of the format, which the line names; nothing was written
        print("trigpoint-disc: %s" % one_line(e), file=sys.stderr)
        return 1
    except Exception as e:              # noqa: BLE001 -- never a traceback
        print("trigpoint-disc: could not run: %s" % one_line("%s: %s" % (type(e).__name__, e)), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
