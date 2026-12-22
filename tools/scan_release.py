#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scan a release tree for what must not be published.

    python3 tools/scan_release.py TREE --names FILE [--quiet]

Looks in every file under TREE (the .git folder aside) for:

  - files whose name says they hold a secret (.env and .env.*, *.key, *.token, *.pass, *.pem, *.p12, *.pfx,
    id_rsa, id_ed25519, .netrc, .npmrc, .pypirc): reported by name, and never opened;
  - private keys: a PEM block (a BEGIN ... PRIVATE KEY line followed by key material) and a signed-note private key;
  - tokens and canaries of known shapes: GitHub (classic and fine-grained), Slack, Anthropic, OpenAI, AWS, Google,
    Hugging Face, npm, Stripe live keys, JSON web tokens, the broker's agent pass (tpp_ and 43 characters);
  - IPv4 addresses, other than loopback, private, link-local, documentation and multicast ranges and a few public
    resolvers named in docs and tests; numbers in a "section 2.1.4.2" or a version are passed over;
  - host names under names that only private networks use (.local, .lan, .internal, .home.arpa, .ts.net, ...);
  - e-mail addresses, other than placeholders (example.*, .invalid, .test) and the project's own;
  - paths inside a home folder (under /home or /Users), other than placeholders (agent, runner, user);
  - every word or phrase of the word list FILE (people's names, internal hosts and addresses), as whole words and
    in the list's own letter case, so "Tam" never matches "tame" or "Tamsin". Lines starting with "#" and empty
    lines are skipped. A hit is listed for review, and does not fail the scan, when the entry is also an ordinary
    word: when its line starts with "?", or when its lowercase form is found as a word anywhere in the tree (so
    "Hazel" at the start of a sentence is shown for review, not failed). FILE must be outside TREE: the list is
    private and never committed. A file named NOTICE may hold a name (the copyright holder is named there and
    nowhere else); such hits are listed as allowed and do not fail the scan.

A hit that the allow file (TREE/tools/scan_allow.txt, or --allow FILE) lists, by PATH RULE VALUE, is shown as
allowed; that file is public and names published test data only. A token whose random part is a few characters
repeated (a test's stand-in of a real shape) is shown as allowed too.

Each hit is one line, FILE:LINE: RULE: what. A secret is never printed: a token or key hit gives its rule, its
length and its first four characters; a word-list hit gives the entry's number in the list, not the word.

Exit 0 when nothing was found (hits for review aside), 1 when anything was, 2 when the scan could not run.
"""
import argparse
import ipaddress
import os
import re
import sys

# file names that say "secret": reported by name, never opened (a .env file is never read)
SECRET_NAMES = re.compile(r"""^(
      \.env(\..*)?|.*\.env
    | .*\.(key|token|pass|pem|p12|pfx|jks|keystore)
    | id_(rsa|dsa|ecdsa|ed25519)(\.pub)?
    | \.netrc|\.npmrc|\.pypirc|\.git-credentials
)$""", re.X)

_PK = "PRIVATE" + " KEY"                  # spelled apart, so this file never matches its own rules
KEY_RULES = [
    ("private-key-pem", re.compile(r"-----BEGIN [A-Z0-9 ]*" + _PK + r"-----[ \t]*\r?\n[ \t]*[A-Za-z0-9+/=\r\n \t]{40,}")),
    ("private-key-note", re.compile(r"PRIVATE\+KEY\+[^+\s]+\+[0-9a-f]{8}\+[A-Za-z0-9+/]{40,}={0,2}")),
]
TOKEN_RULES = [
    ("github-token", re.compile(r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36}(?![A-Za-z0-9])")),
    ("github-fine-grained-token", re.compile(r"github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}")),
    ("slack-token", re.compile(r"(?<![A-Za-z0-9])xox[abposr]-[0-9]{6,}-[0-9A-Za-z-]{10,}")),
    ("anthropic-key", re.compile(r"sk-ant-[A-Za-z0-9_-]{32,}")),
    ("openai-key", re.compile(r"(?<![A-Za-z0-9_-])sk-(proj-|svcacct-)?[A-Za-z0-9_-]{32,}")),
    ("aws-access-key", re.compile(r"(?<![A-Z0-9])(AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])")),
    ("google-api-key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("huggingface-token", re.compile(r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{34}(?![A-Za-z0-9])")),
    ("npm-token", re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])")),
    ("stripe-live-key", re.compile(r"(sk|rk)_live_[A-Za-z0-9]{20,}")),
    ("json-web-token", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}")),
    ("broker-pass", re.compile(r"(?<![A-Za-z0-9_])tpp_[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])")),
]

IPV4 = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?![\w]|\.\d)")
# the ranges no private address of ours lives in, or that every doc and test names: never a hit
IP_ALLOWED_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "255.255.255.255/32")]
IP_ALLOWED = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "9.9.9.10", "149.112.112.112",
              "1.2.3.4"}
NOT_AN_IP_BEFORE = re.compile(r"(section|§|rfc ?\d+|version|release)[^\n]{0,30}$|\bv\s*$", re.I)
NET_SUFFIX = re.compile(r"/(\d{1,2})(?!\d)")

PRIVATE_HOST = re.compile(
    r"(?<![\w.-])([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]+)*)"
    r"\.(local|lan|internal|intranet|corp|localdomain|home\.arpa|ts\.net|tailscale)(?![\w.-])")
CODE_WORDS = {"self", "cls", "env", "this", "os", "args", "ctx", "opts", "config", "cfg", "a", "p", "s", "x", "t",
              "options", "settings", "conf", "o", "r", "m", "d", "k", "v"}

HOME_PATH = re.compile(r"(?<![\w.])/(home|Users)/([A-Za-z0-9._-]+)/")
HOME_OK = {"agent", "runner", "user", "you", "me", "name", "USER", "ubuntu", "nobody"}

EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?![\w-])")
EMAIL_OK_DOMAINS = {"example.com", "example.org", "example.net", "trigpoint.xyz", "github.com",
                    "users.noreply.github.com", "anthropic.com",
                    # made-up addresses the parts' tests use
                    "acme.com", "api.acme.com", "x.com", "x.org", "z.org", "b.c", "b.com"}
EMAIL_OK_SUFFIXES = (".example", ".invalid", ".test", ".localhost", ".example.com", ".example.org")

BINARY_SNIFF = 8192
MAX_TEXT = 64 * 1024 * 1024


def load_names(path):
    """[(number, pattern, lowercase pattern or None, marked common)] from the word list; the words themselves are
    never printed."""
    out = []
    with open(path, encoding="utf-8") as f:
        n = 0
        for line in f:
            w = line.strip()
            if not w or w.startswith("#"):
                continue
            n += 1
            common = w.startswith("?")
            w = w.lstrip("?=").strip()                   # "=" (exact case) is the rule for every entry now
            if not w:
                continue

            def rx(word):
                body = r"\s+".join(re.escape(part) for part in word.split())
                return re.compile(r"(?<![A-Za-z0-9_])" + body + r"(?![A-Za-z0-9_])")
            low = rx(w.lower()) if w.lower() != w else None
            out.append((n, rx(w), low, common))
    return out


def hint(s):
    return "%d characters, starting %r" % (len(s), s[:4])


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def ip_hit(text, m):
    addr = m.group(1)
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False                                     # 999.1.1.1 and the like: not an address
    if addr in IP_ALLOWED or any(ip in net for net in IP_ALLOWED_NETS):
        return False
    before = text[max(0, m.start() - 40):m.start()]
    if NOT_AN_IP_BEFORE.search(before):
        return False                                     # RFC 9162 section 2.1.4.2, a version, ...
    net = NET_SUFFIX.match(text, m.end())
    if net and int(net.group(1)) <= 24:
        try:
            if ipaddress.ip_network("%s/%s" % (addr, net.group(1)), strict=True):
                return False                             # a whole network named in a rule (100.64.0.0/10), no host
        except ValueError:
            pass
    return True


def email_hit(text, m):
    if text[max(0, m.start() - 3):m.start()].endswith("//") or text[max(0, m.start() - 3):m.start()] == "://":
        return False                                     # a URL's user part (https://u@host/): judged as a URL
    d = m.group(1).lower().rstrip(".")
    if d in EMAIL_OK_DOMAINS or d.endswith(EMAIL_OK_SUFFIXES):
        return False
    tld = d.rsplit(".", 1)[-1]
    return len(tld) >= 2 and not tld.isdigit()           # a@b.c, package@1.0.0: placeholders and versions


def placeholder(token):
    """A made-up token of a real shape whose random part is a few characters repeated (xoxb-111...-ZZZ...): a test's
    stand-in, not a secret. Real tokens are random: dozens of distinct letters and digits."""
    body = re.sub(r"^(gh[pousr]_|github_pat_|xox[abposr]-|sk-ant-|sk-|AKIA|ASIA|AIza|hf_|npm_|tpp_)", "", token)
    return len(set(c for c in body if c.isalnum())) < 6


def scan_text(rel, text, names, binary, name_hits, seen_lower):
    hits, allowed = [], []
    for rule, rx in KEY_RULES + TOKEN_RULES:
        for m in rx.finditer(text):
            entry = (rel, line_of(text, m.start()), rule, hint(m.group(0)))
            if rule in dict(TOKEN_RULES) and placeholder(m.group(0)):
                allowed.append(entry + ("a placeholder: its random part is a few characters repeated",))
            else:
                hits.append(entry)
    if binary:
        return hits, allowed
    named = []                                           # spans the word list covers: reported by entry number only
    for n, rx, low, _ in names:
        if low is not None and low.search(text):
            seen_lower.add(n)
        for m in rx.finditer(text):
            named.append((m.start(), m.end()))
            entry = (rel, line_of(text, m.start()), "word-list", "entry %d of the word list" % n)
            if os.path.basename(rel) == "NOTICE":
                allowed.append(entry + ("a NOTICE file names the copyright holder",))
            else:
                name_hits.append((n, entry))

    def covered(m):
        return any(s < m.end() and m.start() < e for s, e in named)
    for m in IPV4.finditer(text):
        if ip_hit(text, m) and not covered(m):
            hits.append((rel, line_of(text, m.start()), "ip-address", m.group(1)))
    for m in PRIVATE_HOST.finditer(text):
        first = m.group(1).split(".")[0]
        if first.lower() in CODE_WORDS or covered(m):
            continue
        hits.append((rel, line_of(text, m.start()), "private-host-name", m.group(0)))
    for m in HOME_PATH.finditer(text):
        if m.group(2) not in HOME_OK and not covered(m):
            hits.append((rel, line_of(text, m.start()), "home-folder-path", "a path in a home folder"))
    for m in EMAIL.finditer(text):
        if email_hit(text, m) and not covered(m):
            hits.append((rel, line_of(text, m.start()), "e-mail-address", "an address at %s" % m.group(1)))
    return hits, allowed


def scan(tree, names, skip=None):
    """(hits, allowed, review)."""
    hits, allowed, name_hits, seen_lower = [], [], [], set()
    for dirpath, dirnames, filenames in os.walk(tree):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for d in dirnames:
            if SECRET_NAMES.match(d):
                hits.append((os.path.relpath(os.path.join(dirpath, d), tree), 0, "secret-file-name", "a folder"))
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, tree)
            if SECRET_NAMES.match(fn):
                hits.append((rel, 0, "secret-file-name", "not opened"))
                continue
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            if skip and os.path.realpath(full) == os.path.realpath(skip):
                continue                                 # the allow file names what it allows
            if os.path.getsize(full) > MAX_TEXT:
                hits.append((rel, 0, "too-large-to-scan", "%d bytes" % os.path.getsize(full)))
                continue
            with open(full, "rb") as f:
                raw = f.read()
            binary = b"\0" in raw[:BINARY_SNIFF]
            text = raw.decode("latin-1") if binary else raw.decode("utf-8", "replace")
            h, a = scan_text(rel, text, names, binary, name_hits, seen_lower)
            hits += h
            allowed += a
    common = {n for n, _, _, marked in names if marked} | seen_lower
    review = [e for n, e in name_hits if n in common]
    hits += [e for n, e in name_hits if n not in common]
    return hits, allowed, review


def load_allow(path):
    """[(path, rule, value)] from the allow file: one entry a line, PATH RULE VALUE, VALUE '*' for every hit of RULE in
    PATH. It is public, in the tree: it names published test data, never a secret (a token hit shows no value)."""
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                parts = line.split(None, 2)
                if len(parts) != 3:
                    raise ValueError("an allow line is PATH RULE VALUE: %r" % line)
                out.append(tuple(parts))
    return out


def apply_allow(hits, allow):
    kept, allowed, used = [], [], set()
    for h in hits:
        rel, _, rule, what = h
        for i, (p, r, v) in enumerate(allow):
            if p == rel and r == rule and (v == "*" or v == what):
                allowed.append(h + ("listed in the allow file",))
                used.add(i)
                break
        else:
            kept.append(h)
    unused = [allow[i] for i in range(len(allow)) if i not in used]
    return kept, allowed, unused


def inside(path, tree):
    p, t = os.path.realpath(path), os.path.realpath(tree)
    return p == t or p.startswith(t.rstrip(os.sep) + os.sep)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Scan a release tree for keys, tokens, addresses and names.")
    ap.add_argument("tree")
    ap.add_argument("--names", required=True, help="the word list, a file outside the tree")
    ap.add_argument("--allow", help="an allow file (default: TREE/tools/scan_allow.txt, if there)")
    ap.add_argument("--quiet", action="store_true", help="print only the hits and the summary")
    a = ap.parse_args(argv)
    if not os.path.isdir(a.tree):
        print("scan_release: %s is not a folder" % a.tree, file=sys.stderr)
        return 2
    if inside(a.names, a.tree):
        print("scan_release: the word list must be outside the tree it scans (it is private)", file=sys.stderr)
        return 2
    try:
        names = load_names(a.names)
    except (OSError, UnicodeDecodeError) as e:
        print("scan_release: cannot read the word list: %s" % e.__class__.__name__, file=sys.stderr)
        return 2
    allow_path = a.allow or os.path.join(a.tree, "tools", "scan_allow.txt")
    try:
        allow = load_allow(allow_path) if (a.allow or os.path.isfile(allow_path)) else []
    except (OSError, ValueError) as e:
        print("scan_release: cannot read the allow file: %s" % e, file=sys.stderr)
        return 2
    hits, allowed, review = scan(a.tree, names, skip=allow_path if allow else None)
    hits, by_list, unused = apply_allow(hits, allow)
    allowed += by_list
    for rel, line, rule, what in hits:
        print("%s:%d: %s: %s" % (rel, line, rule, what))
    if not a.quiet:
        for rel, line, rule, what, why in allowed:
            print("allowed: %s:%d: %s: %s (%s)" % (rel, line, rule, what, why))
    for rel, line, rule, what in review:
        print("review: %s:%d: %s: %s (the entry is also an ordinary word: look at it by hand)" % (rel, line, rule,
                                                                                                  what))
    for p, r, v in unused:
        print("note: the allow file's entry %s %s %s matched nothing" % (p, r, v))
    print("scan_release: %d hit%s, %d for review, %d allowed, %d word-list entr%s" % (
        len(hits), "" if len(hits) == 1 else "s", len(review), len(allowed), len(names),
        "y" if len(names) == 1 else "ies"))
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
