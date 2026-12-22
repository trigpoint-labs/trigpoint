#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The words test: none of the words this project never ships, anywhere in a release tree.

    python3 tools/check_words.py TREE [--quiet]

Looks in every text file under TREE (the .git folder, the licence texts and the disc's published test vectors aside)
for the words and claims below, as whole words in any letter case, a phrase across a line break too. Two kinds of
use are passed over, and listed as allowed unless --quiet:

  - ordinary technical phrases that make no claim about this project (ALLOW below: thread-safe, Apple's Secure
    Enclave, "keep it safe" said of a private key, a TLS certificate, Python's quote(..., safe=""), CSS's
    safe-area-inset, and the like);
  - "title" and "titles" outside prose: they are banned in the sense of a championship, so they count only in
    Markdown and text files, never in code (an HTML title, an issue's title, an option named --title).

The words are kept split in this file, so it passes its own test. The disc carries the same list in its own test
(disc/tests/test_housekeeping.py), for a disc taken alone.

It also looks for "holds" or "held" said as a verdict (the project's words rule: a check, a pin, a lift, a row or a wall
checks out, matches or is in place; it never "holds", and nothing is stamped HELD or DENIED). This rule is narrow, so a
literal use passes ("holds the keys", "a file holds a token", "held for a person", "held by the daemon's defaults",
MAX_HELD). In prose (Markdown and text, their examples included) and in each quoted string in code: a line or string
that ends in a colon and the bare verdict, or begins with the verdict and a colon, and the verdict said "again", of
"everything" or of "which limits". In code's quoted strings also: a stamp in capitals, or a "not ... hold" with
nothing held after it (", so", ".", a closing quote), unless it says what the thing does not hold ("which the disc
does not hold"). Comments and docstrings in code are not read for it.

Each hit is one line, FILE:LINE: WORD. Exit 0 when there is none, 1 when there is one, 2 when it could not run.
"""
import argparse
import os
import re
import sys

BANNED = [w.replace("|", "") for w in (
    "auto|nomous", "auto|nomously", "veri|fied", "tamper|-proof", "tamper|proof", "tamper| proof", "certi|fied",
    "certi|ficate", "certi|ficates", "the same| agent", "keeps it| honest", "records| everything",
    "sec|ure", "sec|urely", "sa|fe", "sa|fely",
    # a sports vocabulary this project doesn't use
    "bo|ut", "bo|uts", "weigh|-in", "weigh|-ins", "score|card", "score|cards", "conten|der", "conten|ders",
    "figh|ter", "figh|ters", "refe|ree", "refe|rees", "sanc|tion", "sanc|tions", "sanc|tioned", "re|match",
    "re|matches", "ti|tle", "ti|tles")]
PROSE_ONLY = {"ti" + "tle", "ti" + "tles"}
PROSE = (".md", ".txt", ".rst")
CLAIMS = [r"(stop|prevent|block)s?\s+(all\s+)?prompt[-\s]+injections?"]

_SAFE, _SECURE, _CERT = "sa" + "fe", "sec" + "ure", "certi" + "ficate"
ALLOW = [
    r"\b(thread|type|async|signal|memory)-" + _SAFE,         # thread-safe and its kind
    r"\bfail(s|ed)?[-\s]+" + _SAFE,                          # fail-safe: falls back to the closed state
    r"only\s+as\s+" + _SAFE + r"\s+as",                      # a stated limit, not a claim
    _SAFE + r"\s*=", _SAFE + r"-area-inset",                 # Python's quote(..., safe=""), CSS's safe-area-inset
    _SECURE + r"\s+enclave",                                 # Apple's Secure Enclave, a product's name
    r"keep\s+(it|them)\s+" + _SAFE,                          # an instruction about a private key
    _SAFE + r"\s+to\s+run\s+again", r"again\s+is\s+" + _SAFE,   # a command that can be run twice
    r"true\s+or\s+" + _SAFE,                                 # "nor do the names say that a disc is true or ..."
    _CERT + r"[-\s]transparency",                            # the name of RFC 6962's trees
    r"\b(tls|ca|pem|test|real|x\.509)\s+" + _CERT + "s?",    # TLS certificates, in the leak probe
    _CERT + r"\s+authorit(y|ies)", r"issued\s+a\s+" + _CERT, r"begin\s+" + _CERT,
    r"\b" + _CERT + r"\s+(that\s+)?match(es|ed)\s+the\s+host\s+name", r"holds\s+no\s+" + _CERT,
    r"not\s+a\s+" + _CERT,
]
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}

# "holds" as a verdict (see the module's docstring). The verdict words are built from pieces, so this file passes.
_H, _HD = "ho" + "lds", "he" + "ld"
VERDICT_ANY = [                                        # prose, and code's strings: (pattern, what it is), lowercased
    (r":[ \t]+%s[ \t]*$" % _H, "a line ending in the verdict"),
    (r"(^|[\"'`(])%s:" % _H, "a line or string beginning with the verdict"),
    (r"\b%s\s+again\b" % _H, "the verdict, again"),
    (r"\beverything\s+%s\b" % _H, "the verdict, of everything"),
    (r"\bwhich\s+limits\s+%s\b" % _HD, "the verdict, of which limits"),
]
VERDICT_CODE = [                                       # code only, inside a quoted string
    (r"\b(doesn't|does\s+not|didn't|did\s+not|don't|do\s+not)\s+hold\b(?=\s*([.,;:()\]\"'`]|$))",
     "the verdict, not held"),
]
VERDICT_STAMP = r"\b(" + _HD.upper() + "|DEN" + r"IED)\b"         # case kept: a stamp is in capitals
VERDICT_LITERAL = [r"\bwhich\s+[\w' -]{1,40}?(doesn't|does\s+not|didn't|did\s+not)\s+hold\b",
                   r"\b(it|they)\s+(doesn't|does\s+not|don't|do\s+not)\s+hold\b"]
_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|`(?:[^`\\\n]|\\.)*`')
_COMMENT = re.compile(r"^\s*(#|//|/?\*|<!--)")


def verdict_hits(text, prose=True):
    """[(line, what)] for every "holds"/"held" said as a verdict, by the narrow rule above."""
    out = []
    if prose:
        low = text.lower()
        for pat, what in VERDICT_ANY:
            for m in re.finditer(pat, low, re.M):
                out.append((low.count("\n", 0, m.start()) + 1, what))
    else:
        doc = False                                    # inside a docstring (a triple-quoted string)
        for n, line in enumerate(text.split("\n"), 1):
            quotes = line.count('"' * 3) + line.count("'" * 3)
            if quotes or doc:
                doc = doc != (quotes % 2 == 1)
                continue
            if _COMMENT.match(line):
                continue
            for s in _STRING.finditer(line):
                body = re.sub(r"\\(.)", r"\1", s.group(0)[1:-1])
                if re.search(VERDICT_STAMP, body):
                    out.append((n, "a stamp"))
                low_body = body.lower()
                spans = [m.span() for a in VERDICT_LITERAL for m in re.finditer(a, low_body)]
                for pat, what in VERDICT_ANY + VERDICT_CODE:
                    for m in re.finditer(pat, low_body):
                        if not any(a <= m.start() and m.end() <= b for a, b in spans):
                            out.append((n, what))
    return sorted(set(out))


def skipped(rel):
    """Files not looked at: the licence texts (legal text, as published) and the disc's published test vectors."""
    base = os.path.basename(rel)
    return base.startswith("LICENSE") or rel.startswith("disc/tests/vectors/")


def word_hits(text, prose=True):
    """[(line, word)] for every banned word or claim in text outside an allowed phrase."""
    low = text.lower()
    allowed = [m.span() for a in ALLOW for m in re.finditer(a, low)]
    pats = [(w, r"\b%s\b" % r"\s+".join(map(re.escape, w.split()))) for w in BANNED if prose or w not in PROSE_ONLY]
    pats += [(c, c) for c in CLAIMS]
    out = []
    for word, pat in pats:
        for m in re.finditer(pat, low):
            inside = [(a, b) for a, b in allowed if a <= m.start() and m.end() <= b]
            out.append((low.count("\n", 0, m.start()) + 1, word, bool(inside)))
    return sorted(out)


def scan(tree):
    """(hits, allowed): lists of (relative path, line, word)."""
    hits, allowed = [], []
    for dp, dn, fn in os.walk(tree):
        dn[:] = sorted(d for d in dn if d not in SKIP_DIRS)
        for f in sorted(fn):
            path = os.path.join(dp, f)
            rel = os.path.relpath(path, tree).replace(os.sep, "/")
            if skipped(rel) or os.path.islink(path) or not os.path.isfile(path):
                continue
            with open(path, "rb") as fh:
                data = fh.read()
            if b"\0" in data:
                continue                                   # binary
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                continue
            for line, word, ok in word_hits(text, prose=rel.endswith(PROSE)):
                (allowed if ok else hits).append((rel, line, word))
            for line, what in verdict_hits(text, prose=rel.endswith(PROSE)):
                hits.append((rel, line, "%s as a verdict (%s)" % (_H, what)))
    return hits, allowed


def main(argv=None):
    ap = argparse.ArgumentParser(description="Check a release tree for the words this project never ships.")
    ap.add_argument("tree")
    ap.add_argument("--quiet", action="store_true", help="print only the hits and the summary")
    a = ap.parse_args(argv)
    if not os.path.isdir(a.tree):
        print("check_words: %s is not a folder" % a.tree, file=sys.stderr)
        return 2
    hits, allowed = scan(a.tree)
    for rel, line, word in hits:
        print("%s:%d: %s" % (rel, line, word))
    if not a.quiet:
        for rel, line, word in allowed:
            print("allowed: %s:%d: %s (a technical phrase)" % (rel, line, word))
    print("check_words: %d hit%s, %d allowed" % (len(hits), "" if len(hits) == 1 else "s", len(allowed)))
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
