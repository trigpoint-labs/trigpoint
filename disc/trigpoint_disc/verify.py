# SPDX-License-Identifier: Apache-2.0
"""trigpoint-verify: check a Trigpoint disc, with nothing but the file and Python's standard library.

    trigpoint-verify DISC [--owner KEY] [--witness VKEY]... [--known CHECKPOINT]... [--refusal RECORD]...
                     [--archive ARCHIVE]... [--detail | --json | --quiet]

DISC is an export file (or a place: a directory holding an unpacked disc).
--owner KEY       the key you expect approved the disc's first roles statement (its root of authority), in any of
                  the three kinds: an Ed25519 verifier key or the base64 of its 32 bytes; es256:<base64 of the
                  65-byte P-256 point> or webauthn-es256:<base64 of the point>; <kind>:sha256:<64 hex digits>,
                  a key's fingerprint, as the key: lines print it; sha256:<64 hex digits>, the key with that
                  fingerprint, of whichever kind; or a file holding one of these. An argument in the form of a key is always
                  read as that key and no file is looked up; any other argument is a file's path (SPEC.md VER-7)
--witness VKEY    a witness key you trust (a verifier key, or a file holding one, read by the same rule); repeatable
--known FILE      a checkpoint of one of the disc's logs that you held before (a witness's latest, as trigpoint-witness
                  latest prints it, say); repeatable. It shows a copy cut back below its size; a cosignature the
                  copy carries never does (SPEC.md VER-10)
--refusal FILE    a refusal record by a witness you trust (SPEC.md section 15.4); repeatable
--archive A       an archive disc (an export or a place) that DISC's offloaded rows name (SPEC.md section 9.5);
                  repeatable. Each is checked alone (with --owner and --witness), then against DISC, byte for byte
                  (ARC-3). An archive DISC names but you do not give is reported, not a failure

Without --owner, --witness or --known every key comes from the disc itself, and the best result is unanchored.

By default it prints the answer first: one line, the result word and a plain sentence, or, when the result is fails
or diverged, the first fails: or diverged: line itself (cut short if it is long); then any line a reduced display
must keep, a more: line, and the result line. That is a reduced display (SPEC.md VER-11).
--detail prints the full report, the one SPEC.md VER-5, VER-10 and KEY-2 speak of: every reason, the keys used, and
what the result does not show. Read it before you rely on a result.
--quiet is a reduced display too: it prints the result line, and before it the first reason when the result is fails
(the first fails: line, and any no conformance result: line) or diverged (the first diverged: line). It hides the
key:, newest: and cannot check: lines.
--json prints the full report as one JSON object. --detail, --json and --quiet are one each: two of them together
are a usage error (exit 2).

The last line is the result, "result: " and one of witnessed, consistent-unwitnessed, unanchored, diverged, or
fails; it is the only line that starts "result:" (SPEC.md VER-9). Each failure is a line "fails: <class>: <what>
[<SPEC.md identifier>]", citing a rule the disc breaks. In the full report, lines "cannot check:" say what the file
cannot show, and for a sealed-run disc, lines "sealed-run C1 envelopes: ok" (C1 to C7) say which of the profile's seven checks failed, and
"sealed-run first failing:" names the first.

Exit status (SPEC.md VER-8): 0 for witnessed, consistent-unwitnessed and unanchored; 1 for fails; 3 for diverged;
2 if the command could not run (no such file, bad arguments, or a pin that is not well formed: an --owner or --witness that
is not a key of the right type, a --known file that is not a signed checkpoint, or a --refusal file that is not a
refusal record in the form SPEC.md section 15.4 gives; SPEC.md VER-7).

It reads only the files named, starts no other program, and opens no network connection. It writes nothing to the
disc, to the place or to any file you named; Python itself may write its own bytecode cache (__pycache__ folders)
beside the code it runs, unless that is turned off (PYTHONDONTWRITEBYTECODE=1, or python3 -B).
"""
import contextlib
import signal
import argparse
import json
import os
import re
import sys

from . import __version__
from . import check as checker
from . import fmt, safeio

EXIT = {"witnessed": 0, "consistent-unwitnessed": 0, "unanchored": 0, "diverged": 3, "fails": 1}

# A fails that rests only on faults of this checker (checker-error) is no conformance result: not a verdict about the
# disc. It is said on a line of its own, just before the result line, in every mode (SPEC.md VER-1, section 14).
# The answer the default display gives first, for each result word that passes: one plain sentence, true of every
# disc that gets the word (SPEC.md VER-4, section 16). fails and diverged give their first reason instead.
ANSWER = {
    "witnessed": "the record is intact, and for each log with rows, a witness you trust signed it at two sizes at two "
                 "times: what it saw at the first had not changed by the second, by the witness's own clock",
    "consistent-unwitnessed": "the record is intact and matches what you pinned, but no witness you trust has seen "
                              "it all grow, so it could have been rewritten before anyone outside looked",
    "unanchored": "the record is intact, but some or all of it rests only on keys from the disc itself, so it shows "
                  "only that it agrees with itself (--owner pins the owner's key)",
}
# The same sentences for a disc whose offloaded rows were not checked (an archive its offloaded rows name was not
# given with --archive, SPEC.md ARC-3): the check reached only the rows the disc holds, so the answer does not say
# "the record" (VER-11). The rest of each sentence is ANSWER's.
UNCHECKED = "the rows on this disc are intact (its offloaded rows were not checked: give their archive with --archive)"
ANSWER_OFFLOADED = {
    "witnessed": UNCHECKED + ANSWER["witnessed"][len("the record is intact"):],
    "consistent-unwitnessed": UNCHECKED + ", and match" + ANSWER["consistent-unwitnessed"][
        len("the record is intact and matches"):],
    "unanchored": UNCHECKED + ANSWER["unanchored"][len("the record is intact"):],
}
SHORT = 200                                 # the longest first line, in characters, before a reason is cut short

NO_CONFORMANCE = ("no conformance result: this checker could not finish a check (checker-error), so this fails is "
                  "not a verdict about the disc")


@contextlib.contextmanager
def quiet_pipe():
    """While the body runs, a closed pipe on standard output ends the command quietly, as other tools do (SIGPIPE at
    its default). The handler the process had before is put back when the body ends, however it ends: so a command's
    main called in-process (a test, or another program) leaves the caller's SIGPIPE handler as it found it, and a
    later write to a closed pipe in that caller cannot kill it."""
    with any_encoding():
        if not hasattr(signal, "SIGPIPE"):
            yield
            return
        before = signal.getsignal(signal.SIGPIPE)
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        try:
            yield
        finally:
            signal.signal(signal.SIGPIPE, before if before is not None else signal.SIG_DFL)


@contextlib.contextmanager
def any_encoding():
    """While the body runs, text that standard output's or standard error's encoding cannot hold (a key name in
    Chinese under PYTHONIOENCODING=latin-1, say) is written with backslash escapes (\\u4e2d and the like), never an
    error: so no output encoding turns a report into exit 2 (no result). The streams' own error handlers are put
    back when the body ends."""
    saved = []
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure") and getattr(stream, "errors", None) not in (None, "backslashreplace"):
            try:
                saved.append((stream, stream.errors))
                stream.reconfigure(errors="backslashreplace")
            except (ValueError, OSError, AttributeError):
                saved.pop()
    try:
        yield
    finally:
        for stream, errors in saved:
            try:
                stream.reconfigure(errors=errors)
            except (ValueError, OSError, AttributeError):
                pass


def pin_text(s, what):
    """A key pin given on the command line (--owner, --witness): the key itself, or the text of the file it names
    (SPEC.md VER-7). The rule leaves nothing to guess: an argument that has the form of a key (check.key_form: 44
    characters of canonical base64 of 32 bytes, <name>+<8 hex digits>+<base64 of 33 bytes>, es256: or
    webauthn-es256: and the base64 of 65 bytes, or <kind>:sha256:<64 hex digits>) is read as that key,
    and no file is looked up, so a file planted under that name in the folder the command runs in is never read in
    its place. Any other argument is the path of a file holding the key. An empty argument (the shape --owner
    "$UNSET" takes), an argument that is neither a key nor a file, a file that cannot be read or is not UTF-8 text,
    and an argument holding bytes that are not UTF-8 are each a pin that is not well formed: UsageError (VER-7)."""
    if not s.strip():
        raise checker.UsageError("%s is empty: it is neither a key nor a file (an unset shell variable, perhaps)"
                                 % what)
    if checker.key_form(s):
        return s
    if os.path.isfile(s):
        try:
            raw = safeio.read_input(s)
        except OSError as e:
            raise checker.UsageError("%s %s: the file cannot be read: %s" % (what, _one_line(s), e.strerror or e)) \
                from None
        try:
            return raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            raise checker.UsageError("%s %s: the file is not UTF-8 text, so it holds no key" % (what, _one_line(s))) \
                from None
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        raise checker.UsageError("%s: the argument holds bytes that are not UTF-8, so it is no key" % what) from None
    raise checker.UsageError("%s %s is not in the form of a key (44 characters of base64, a verifier key "
                             "<name>+<key ID>+<base64>, es256:<base64>, webauthn-es256:<base64> or "
                             "<kind>:sha256:<hex>), and names no file" % (what, _one_line(s)[:120]))


def pin_file(s, what):
    """A pin file given on the command line (--known, --refusal): its bytes. An empty argument, or a file that cannot
    be read, is a pin that is not well formed: UsageError, no result (VER-7)."""
    if not s.strip():
        raise checker.UsageError("%s is empty: it names no file (an unset shell variable, perhaps)" % what)
    try:
        return safeio.read_input(s)
    except OSError as e:
        raise checker.UsageError("%s %s: the file cannot be read: %s" % (what, _one_line(s), e.strerror or e)) \
            from None


def _read(path):
    if os.path.isdir(path):
        return checker.read_place(path)
    return checker.read_export(safeio.read_input(path))


def run(path, owner=None, witnesses=(), known=(), refusals=(), archives=()):
    """Check the disc at path (with the archives at the paths given, SPEC.md ARC-3). Returns the report."""
    disc, rep = _read(path)
    held = [pin_file(k, "--known") for k in known]
    records = [pin_file(r, "--refusal") for r in refusals]
    given = []
    for a in archives:
        if not a.strip():
            raise checker.UsageError("--archive is empty: it names no archive (an unset shell variable, perhaps)")
        adisc, arep = _read(a)
        given.append((_one_line(a), adisc, arep))
    return checker.check(disc, rep, owner=owner, witnesses=list(witnesses), known=held, refusals=records,
                         archives=given)


# Characters that some reader takes for the end of a line, or that reorder what a terminal shows: the C0 and C1
# controls and DEL; U+0085 (NEL), U+2028 and U+2029, which Python's splitlines and some viewers break at; and the
# bidirectional controls. Each is written as an escape, so no item spills onto a second line (SPEC.md VER-9).
_UNSAFE = set(range(0x20)) | set(range(0x7F, 0xA0)) | {0x2028, 0x2029, 0x061C, 0x200E, 0x200F} | set(
    range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | set(range(0xD800, 0xE000))
# (the last range: lone surrogates, which is how Python holds the bytes of a file name that are not UTF-8; they
# cannot be printed, so they are written as escapes too)


def _one_line(text):
    """Text for one report line: control characters and Unicode line breaks (a newline in a file name, a U+2028 in
    a profile, say) are escaped, so that no line the report prints can be taken for another, and the result line
    stays the only one (SPEC.md VER-9). A backslash is left as it is, so that text escaped once is the same when it
    is escaped again (a message is often built from parts already escaped): the escapes are for reading, and a
    name that must be given back as it is printed (a witness's origins and key names) is refused if it holds a
    backslash or anything this escapes (witness.origin_ok, keygen)."""
    return "".join(c if ord(c) not in _UNSAFE else ("\\x%02x" % ord(c) if ord(c) < 0x100 else "\\u%04x" % ord(c))
                   for c in str(text))


one_line = _one_line


def os_words(e):
    """A file-system error as a full sentence (never Python's raw "[Errno 2] ..." line): what went wrong, at which
    path. Every command prints its OS errors through this."""
    if not isinstance(e, OSError) or isinstance(e, checker.Changed):
        return str(e)                                    # (a place that changed while it was read: its own sentence)
    path = e.filename if e.filename is not None else None
    where = (" %s" % _one_line(path)) if path is not None else ""
    if isinstance(e, FileNotFoundError):
        return "there is no file or folder at%s (check the path); nothing was written" % (where or " that path")
    if isinstance(e, IsADirectoryError):
        return "%s is a folder, where a file was wanted; nothing was written" % (where.strip() or "that path")
    if isinstance(e, NotADirectoryError):
        return "a part of the path%s is a file, where a folder was wanted; nothing was written" % where
    if isinstance(e, PermissionError):
        return "permission was refused for%s; nothing was written" % (where or " that path")
    if isinstance(e, FileExistsError):
        if e.strerror and "never" in e.strerror:           # the command's own words: say them once, with the path
            return "%s%s; nothing was written" % (e.strerror, where and (" (%s)" % where.strip()))
        return "a file is already there%s, and it is never written over" % (where and (" (%s)" % where.strip()))
    return "could not read or write%s: %s" % (where, (e.strerror or str(e)).rstrip("."))


def _when(ts):
    """A cosignature timestamp (seconds since 1970) as a UTC time."""
    import datetime
    try:
        return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return "%d seconds after 1970" % ts


def newest_lines(rep):
    """VER-10: per log, the largest checkpoint a witness the user trusts cosigned, and when; no result says the disc
    is the newest copy, so this is what a user compares with the witness's latest."""
    out = []
    for name, info in sorted(rep.logs.items()):
        if info.newest is None:
            out.append("newest: log %s: no checkpoint cosigned by a witness you trust" % name)
        else:
            size, ts, who = info.newest
            line = ("newest: log %s: the largest checkpoint cosigned by a witness you trust is at size %d, cosigned "
                    "%s by %s; the log has %s" % (name, size, _when(ts), who, fmt.plural(info.count, "row")))
            if info.since is not None:
                line += ("; the same witness cosigned size %d earlier, %s, so %s shown unchanged "
                         "between %s and %s (VER-4; both times are the witness's own timestamps, by its clock)"
                         % (info.since[0], _when(info.since[1]), "the log's first row is" if info.since[0] == 1
                            else "the first %d rows are" % info.since[0], _when(info.since[1]), _when(ts)))
            elif size:
                line += "; the same witness cosigned no smaller checkpoint before it (a first sighting, VER-4)"
            out.append(line)
    return out


def render(rep, path, size=None):
    out = ["trigpoint-verify %s" % __version__]
    out.append("file: %s%s" % (_one_line(path), " (%d bytes)" % size if size is not None else ""))
    if rep.disc:
        # each value as the report holds it (check.py keeps a field only in its own type): never a lookup that a
        # value of another type could break
        out.append("disc: %s   profile: %s   public: %s" % (
            rep.disc, rep.profile if isinstance(rep.profile, str) else "?",
            "yes" if rep.public is True else "no" if rep.public is False else "?"))
    for name, info in sorted(rep.logs.items()):
        status = info.status or "not judged"
        if status == checker.EMPTY:            # VER-4: no result of its own, and not part of the disc's (VER-3)
            status = "empty: no result of its own (left out of the disc's result)"
        if info.start:                         # a cut log (SPEC.md OFF-2, OFF-3): the rows its file holds
            period, digest = info.base_label or (None, None)
            rows = "%s (rows before %d offloaded: archive %s, %s)" % (
                "rows %d to %d" % (info.start, info.count - 1) if info.count > info.start else "no row past its cut",
                info.start, period, digest)
            held = "%s held (one, at %d, in the offloaded row)" % (
                fmt.plural(len(info.checkpoints), "signed checkpoint"), info.start)
        else:
            rows = fmt.plural(info.count, "row")
            held = "%s held" % fmt.plural(len(info.checkpoints), "signed checkpoint")
        out.append("log %s: %s, %s, %s checked, %s"
                   % (name, rows, held, fmt.plural(info.proofs, "consistency proof"), status))
    out += newest_lines(rep)
    for a in rep.archives:                   # one per offloaded row (SPEC.md section 9.5)
        ranges = ", ".join("%s [%s, %s)" % (n, r.get("from"), r.get("to")) for n, r in sorted(a["logs"].items()))
        if a.get("given"):
            out.append("archive: %s %s: %s: given (%s): alone %s; against this disc: %s" % (
                a["period"], a["archive"], ranges, a.get("label"), a.get("result"),
                "fails (see the fails: lines)" if any(
                    f.must in ("ARC-3", "OFF-2", "ROW-5") and (
                        f.msg.startswith("archive %s:" % a.get("label"))
                        or ("(in archive %s)" % a.get("label")) in f.msg)
                    for f in rep.failures) else "ok"))
        else:
            out.append("archive: %s %s: %s: named, not given" % (a["period"], a["archive"], ranges))
    for k in rep.keys:                       # each key line carries the key's declared custody (SPEC.md KEY-2)
        out.append("key: %s" % k)
    for u in getattr(rep, "witnesses_not_checked", ()):     # never silent (SPEC.md PWIT-2)
        out.append(unchecked_witness_line(u))
    if getattr(rep, "pq", None) is not None:  # a disc with no pq prints no pq: line (SPEC.md section 3.3.1)
        since = rep.pq.get("required_since") or {}
        out.append("pq: PQ-locked since row %d of the lock log (the first roles statement that names a pq key); %s; "
                   "the pq key now: %s%s" % (
                       rep.pq["since_row"],
                       "an approval_pq is required beside the classical approval for the decisions that the roles "
                       "statements from these lock rows on judge: %s (decisions those statements did not judge carry "
                       "what the roles before them required)" % ", ".join("%s from row %d" % (k, v) for k, v in
                                                                          since.items())
                       if since else "the roles in force require an approval_pq for no decision item",
                       rep.pq.get("key") or "none",
                       "" if rep.pq.get("checked") else "; this version does not check approval_pq signatures"))
    for f in rep.failures:
        out.append("fails: %s" % f)
    for d in rep.diverged:
        out.append("diverged: %s" % d)
    for n in rep.notes:
        out.append("note: %s" % n)
    for c in rep.cannot:
        out.append("cannot check: %s" % c)
    if rep.sealed_run:
        for c in rep.sealed_run["checks"]:
            out.append("sealed-run %s %s: %s" % (c["id"], c["name"],
                                                 "ok" if c["ok"] else "fails (%d)" % len(c["failures"])))
        out.append("sealed-run first failing: %s" % (rep.sealed_run["first_failing"] or "none"))
    out = out[:1] + [_one_line(x) for x in out[1:]]
    if not rep.conformance:
        out.append(NO_CONFORMANCE)
    out.append("result: %s" % rep.result)
    return "\n".join(out)


def main(argv=None):
    with quiet_pipe():                      # put back as it was when main returns (an in-process caller's)
        a = build_parser().parse_args(argv)
        try:
            return _main(a)
        except Exception as e:              # noqa: BLE001 -- never a traceback, and never exit 1 without a result
            print("trigpoint-verify: could not run: %s (no result)" % _one_line("%s: %s" % (type(e).__name__, e)),
                  file=sys.stderr)
            return 2


class Once(argparse.Action):
    """A pin that takes one value (--owner): given twice it is a usage error (exit 2), never the last one kept and
    the first dropped unseen (SPEC.md VER-7)."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error("%s was given more than once: it takes one key, and no pin is dropped unseen (SPEC.md "
                         "VER-7)" % option_string)
        setattr(namespace, self.dest, values)


class OnceEach(argparse._StoreAction):
    """An option that keeps one value, given more than once: a usage error (exit 2), never the last value kept and
    the others dropped unseen (red team n2 L3)."""

    def __call__(self, parser, namespace, values, option_string=None):
        seen = namespace.__dict__.setdefault("_given_once", set())
        if self.dest in seen:
            parser.error("%s was given more than once: it takes one value, and none is dropped unseen"
                         % option_string)
        seen.add(self.dest)
        setattr(namespace, self.dest, values)


def once_each(ap):
    """Make every option of ap (and of its subcommands) that stores one value refuse to be given twice, and make ap
    and every subcommand take an option only by its full name (allow_abbrev off: `--own` is not `--owner`, so each
    command takes exactly the names its help lists; red team n9 L2)."""
    ap.allow_abbrev = False
    for act in ap._actions:
        if type(act) is argparse._StoreAction and act.option_strings:
            act.__class__ = OnceEach
        if isinstance(act, argparse._SubParsersAction):
            for sub in act.choices.values():
                once_each(sub)
    return ap


def build_parser():
    ap = argparse.ArgumentParser(prog="trigpoint-verify", description="Check a Trigpoint disc.", allow_abbrev=False)
    ap.add_argument("disc", help="an export file, or a place (a directory)")
    ap.add_argument("--owner", action=Once, help="the key you expect approved the disc's first roles statement: a key "
                                                "in any kind (verifier key, base64, es256:..., webauthn-es256:..., "
                                                "<kind>:sha256:..., sha256:...), or a file holding one; once")
    ap.add_argument("--witness", action="append", default=[], help="a witness key you trust; repeatable")
    ap.add_argument("--known", action="append", default=[],
                    help="a checkpoint you held before (a witness's latest, say); repeatable: it shows a copy cut back "
                         "below its size, which the copy's own cosignatures never do")
    ap.add_argument("--refusal", action="append", default=[],
                    help="a witness's refusal record; repeatable (a file that is not a refusal record is an error, "
                         "exit 2: it is never ignored)")
    ap.add_argument("--archive", action="append", default=[],
                    help="PREVIEW in v0.1, no format promise: an archive disc (an export or a place) that the disc's "
                         "offloaded rows name; repeatable: "
                         "each is checked alone, then against the disc, byte for byte (SPEC.md ARC-3)")
    shown = ap.add_mutually_exclusive_group()          # one display at a time: two of --detail, --json and --quiet
    shown.add_argument("--detail", action="store_true",  # together is a usage error (exit 2), never one dropped unseen
                       help="print the full report: every reason, each log's line and the key: lines, and what the "
                            "result does not show (SPEC.md VER-5, VER-10, KEY-2). Without it, the checker prints its "
                            "answer first, on one line (the result word and a plain sentence, or the first reason when "
                            "the result is fails or diverged), then a line for each kind of pin you gave that did not "
                            "count, then the result line")
    shown.add_argument("--json", action="store_true",
                       help="print the full report as one JSON object (not with --detail or --quiet)")
    shown.add_argument("--quiet", action="store_true",
                    help="a reduced display: print only the result line (and, when the result is fails or "
                         "diverged, the first reason before it, and any no conformance result: line). It hides the key:, newest: and cannot check: lines, which say what "
                         "the result does not show; read the full output before you rely on a result")
    ap.add_argument("--version", action="version", version="trigpoint-verify " + __version__)
    return once_each(ap)


def _main(a):
    if not os.path.exists(a.disc):
        print("trigpoint-verify: no such file: %s" % _one_line(a.disc), file=sys.stderr)
        return 2
    try:
        rep = run(a.disc, pin_text(a.owner, "--owner") if a.owner is not None else None,
                  [pin_text(w, "--witness") for w in a.witness], a.known, a.refusal, a.archive)
    except OSError as e:
        print("trigpoint-verify: %s" % _one_line(os_words(e)), file=sys.stderr)
        return 2
    except checker.UsageError as e:
        print("trigpoint-verify: %s (no result: a pin that is not well formed stops the check)" % _one_line(e),
              file=sys.stderr)
        return 2
    size = os.path.getsize(a.disc) if a.detail and os.path.isfile(a.disc) else None
    print(display(rep, "json" if a.json else "quiet" if a.quiet else "full" if a.detail else "answer", a.disc, size))
    return EXIT[rep.result]


def display(rep, mode, path, size=None):
    """The report as one display prints it (mode: "answer", the default; "full", --detail; "quiet" or "json"), as
    text. Every display reads the same report, whose fields each hold a value of their own type (check.py), so a value
    of any JSON type in any manifest field gives each display its one result line, with the same result word (VER-3,
    VER-9)."""
    if mode == "json":
        return json.dumps(rep.to_json(), indent=1, sort_keys=True)
    if mode == "answer":
        return answer(rep)
    if mode == "quiet":
        out = []
        if rep.failures:                     # the first reason, so a quiet run that fails still says why
            out.append(_one_line("fails: %s" % rep.failures[0]))
        elif rep.diverged:                   # and the first conflict, so a quiet diverged says which pin
            out.append(_one_line("diverged: %s" % rep.diverged[0]))
        else:
            out += _never_silent(rep)
        if not rep.conformance:
            out.append(NO_CONFORMANCE)
        out.append("result: %s" % rep.result)
        return "\n".join(out)
    return render(rep, path, size)


def answer(rep):
    """The default display (a reduced display, SPEC.md VER-11): the answer first, as one line, the result word and a
    plain sentence (ANSWER, or ANSWER_OFFLOADED when an archive the disc's offloaded rows name was not given), or for
    fails and diverged the first reason, cut short past SHORT characters; then, in every result, the lines it never
    leaves out (_kept: a --known pin not judged, each kind of pin the user gave that did not count, offloaded rows not
    checked, a --witness that is the sealed run's own run signer, a witness not checked), a more: line that names
    --detail, the no conformance result: line when there is one (VER-1), and the result line (VER-9)."""
    reasons = rep.failures if rep.result == "fails" else rep.diverged if rep.result == "diverged" else []
    if reasons:
        out = [_short(_one_line("%s: %s" % (rep.result, reasons[0])))]
    else:
        out = ["%s: %s" % (rep.result, (ANSWER_OFFLOADED if _not_given(rep) else ANSWER).get(
            rep.result, "see the full report (--detail)"))]
    out += _kept(rep)
    out.append("more: --detail prints the full report, with %sthe keys used and what %s" % (
        "every reason (%d in all), " % len(reasons) if len(reasons) > 1 else "",
        "the check could not show" if reasons else "this result does not show"))
    if not rep.conformance:                  # just before the result line, as in every display (VER-1)
        out.append(NO_CONFORMANCE)
    out.append("result: %s" % rep.result)
    return "\n".join(out)


def _short(line):
    """line, or, past SHORT characters, the same with each fingerprint or digest (64 hex digits) shown by its first
    8, and if still too long, its start cut at the end of a clause (or else at a space) and the identifier it ends
    with ([MEM-4], say) kept: "... [MEM-4]". The whole line is in the full report."""
    if len(line) <= SHORT:
        return line
    line = re.sub(r"\b([0-9a-f]{8})[0-9a-f]{56}\b", r"\1...", line)
    if len(line) <= SHORT:
        return line
    m = re.search(r" \[[A-Za-z0-9., -]{1,40}\]$", line)
    tail = " ..." + (m.group(0) if m else "")
    head = line[:SHORT - len(tail)]
    cut = max(head.rfind(": "), head.rfind("; "))       # at the end of a clause, if one ends past the line's middle
    if cut < SHORT // 2:
        cut = head.rfind(" ")
    return (head[:cut] if cut >= SHORT // 2 else head) + tail


def _never_silent(rep):
    """The line --quiet keeps when nothing failed or diverged: a --known pin not judged (SPEC.md VER-3), or else a
    witness the disc names of a kind this version does not check (PWIT-2). As it was: --quiet's output is unchanged."""
    out = _unjudged_line(rep)
    if not out:
        out = _witness_line(rep)
    return out


def _kept(rep):
    """The lines the default display keeps in every result, one plain line for each kind (SPEC.md VER-11): a --known
    pin not judged (VER-3); a pin the user gave that did not count, so that the answer is never more reassuring than
    the full report about it: a --known at size 0, one matching an archive not linked to this disc, --known for some
    logs only (VER-10), a --refusal record only listed (VER-6); offloaded rows not checked, because an archive the
    disc's offloaded rows name was not given (ARC-3); a --witness key that is one of a sealed-run disc's run signers
    (section 15, "A run signer given as a witness"); and a witness the disc names of a kind this version does not
    check (PWIT-2), as the full report shows it."""
    out = _unjudged_line(rep)
    kinds = {}
    for kind, line in getattr(rep, "not_counted", ()):
        kinds.setdefault(kind, []).append(line)
    for kind in ("known-zero", "known-unlinked", "known-some", "refusal"):
        lines = kinds.get(kind)
        if lines:
            out.append(_one_line("note: %s%s" % (lines[0], " (and %d more like it)" % (len(lines) - 1)
                                                 if len(lines) > 1 else "")))
    missing = _not_given(rep)
    if missing:
        out.append(_one_line("note: this disc's offloaded rows were not checked: archive %s (%s), which its offloaded "
                             "rows name, was not given; give it with --archive%s" % (
                                 missing[0]["period"], missing[0]["archive"],
                                 " (and %d more not given)" % (len(missing) - 1) if len(missing) > 1 else "")))
    signers = getattr(rep, "witness_run_signers", None) or []
    if signers:
        out.append(_one_line("note: your --witness %s is this disc's own run signer (%s), so its cosignatures add "
                             "little: no rule asks a run signer to keep a witness's promises (SPEC.md section 15, "
                             "\"A run signer given as a witness\")%s" % (
                                 signers[0][0], signers[0][1],
                                 " (and %d more like it)" % (len(signers) - 1) if len(signers) > 1 else "")))
    return out + _witness_line(rep)


def _not_given(rep):
    """The archives the disc's offloaded rows name that were not given with --archive (SPEC.md ARC-3): their rows
    were not checked, so the answer speaks of the rows on the disc, not the record (VER-11)."""
    return [a for a in getattr(rep, "archives", ()) if not a.get("given")]


def _unjudged_line(rep):
    if not rep.known_unjudged:
        return []
    k = rep.known_unjudged[0]                # a pin not judged is never silent (SPEC.md VER-3)
    return [_one_line("note: your --known checkpoint of log %s at size %d was not judged: it lies below the "
                      "log's cut at %d; give archive %s (%s) with --archive%s" % (
                          k["log"], k["size"], k["cut"], k["period"], k["archive"],
                          " (and %d more not judged)" % (len(rep.known_unjudged) - 1)
                          if len(rep.known_unjudged) > 1 else ""))]


def _witness_line(rep):
    if not getattr(rep, "witnesses_not_checked", None):    # never silent (SPEC.md PWIT-2)
        return []
    return [_one_line(unchecked_witness_line(rep.witnesses_not_checked[0])
                      + (" (and %d more)" % (len(rep.witnesses_not_checked) - 1)
                         if len(rep.witnesses_not_checked) > 1 else ""))]


def unchecked_witness_line(u):
    """The line for a witness the disc names of a kind this version does not check (SPEC.md PWIT-2)."""
    return ("witness: %s+%s (%s, type 0x06, named by the disc): %s; its cosignatures are not trusted and do not "
            "count toward any witness level" % (u["name"], u["key_id"], u["kind"].upper(),
                                                checker.WITNESS_NOT_CHECKED))


if __name__ == "__main__":
    sys.exit(main())
