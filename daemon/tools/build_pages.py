#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the phone page for Cloudflare Pages, with a SHA-256 for every file and one for the whole build.

  python3 tools/build_pages.py OUT_DIR

OUT_DIR gets phone/, shared/, vendor/, img/, fonts/, _redirects, _headers and BUILD_SHA256.txt. The build hash is the
SHA-256 of BUILD_SHA256.txt's file lines: publish it, so anyone can check the page they were served is this build.
The relay is not part of the build: it is a Worker, routed at <host>/relay/*.
"""
import hashlib
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "web")
PARTS = ("phone", "shared", "vendor", "img", "fonts")
HEADERS = """/*
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
  Referrer-Policy: no-referrer
  X-Content-Type-Options: nosniff
  Permissions-Policy: camera=(), microphone=(), geolocation=()
  Cross-Origin-Opener-Policy: same-origin
/phone/sw.js
  Service-Worker-Allowed: /phone/
  Cache-Control: no-cache
"""
REDIRECTS = """/ /phone/ 302
/phone/pair /phone/index.html 200
"""


def main(out):
    if os.path.exists(out):
        shutil.rmtree(out)
    for p in PARTS:
        src = os.path.join(WEB, p)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(out, p))
    with open(os.path.join(out, "_headers"), "w") as f:
        f.write(HEADERS)
    with open(os.path.join(out, "_redirects"), "w") as f:
        f.write(REDIRECTS)
    lines = []
    for d, _, files in sorted(os.walk(out)):
        for n in sorted(files):
            p = os.path.join(d, n)
            rel = os.path.relpath(p, out).replace(os.sep, "/")
            if rel == "BUILD_SHA256.txt":
                continue                                 # _headers and _redirects are in the build: --check reads
                                                         # the headers served, not those files (round 22 fixes L5)
            with open(p, "rb") as f:
                lines.append("%s  %s" % (hashlib.sha256(f.read()).hexdigest(), rel))
    body = "\n".join(lines) + "\n"
    build = hashlib.sha256(body.encode()).hexdigest()
    with open(os.path.join(out, "BUILD_SHA256.txt"), "w") as f:
        f.write(body + "build %s\n" % build)
    print("build %s (%d files)" % (build, len(lines)))


def _header_rules(text):
    """Pages' _headers: path pattern -> {header: value}."""
    rules, cur = [], None
    for ln in text.splitlines():
        if ln and not ln[0].isspace():
            cur = (ln.strip(), {})
            rules.append(cur)
        elif ln.strip() and cur:
            k, _, v = ln.strip().partition(":")
            cur[1][k.strip().lower()] = v.strip()
    return rules


def check(base, build):
    """Against a deployed base URL and the build hash printed when the build was made (never one taken from the site
    itself): the served BUILD_SHA256.txt names that build, every file it lists is served with its SHA-256, and every
    header the build's _headers sets is on the files it covers. Pages reads _headers and _redirects and never serves
    them, so their rules are checked on the responses (round 21 deploy L4, round 22 fixes L5)."""
    import fnmatch
    import urllib.error
    import urllib.request

    def get(rel):
        r = urllib.request.urlopen(base.rstrip("/") + "/" + rel, timeout=30)
        return r.read(), {k.lower(): v for k, v in r.headers.items()}
    text = get("BUILD_SHA256.txt")[0].decode()
    lines = text.splitlines()
    body, last = "\n".join(lines[:-1]) + "\n", lines[-1]
    ok = last == "build " + hashlib.sha256(body.encode()).hexdigest() == "build " + build
    if not ok:
        print("the site names a different build: %s" % last)
    listed = dict(reversed(ln.split("  ", 1)) for ln in lines[:-1])
    rules = []
    for rel, want in sorted(listed.items()):
        if rel in ("_headers", "_redirects"):
            continue
        data, hdrs = get(rel)
        if hashlib.sha256(data).hexdigest() != want:
            print("DIFFERS: %s" % rel)
            ok = False
    # the headers: the build's _headers text isn't served, so it comes from the build itself, by its digest
    src = os.environ.get("TP_BUILD_DIR")
    if src and os.path.exists(os.path.join(src, "_headers")):
        ht = open(os.path.join(src, "_headers"), "rb").read()
        if hashlib.sha256(ht).hexdigest() != listed.get("_headers"):
            print("the _headers given isn't this build's")
            ok = False
        rules = _header_rules(ht.decode())
        for rel in sorted(listed):
            if rel in ("_headers", "_redirects"):
                continue
            hdrs = get(rel)[1]
            for pat, want in rules:
                if fnmatch.fnmatch("/" + rel, pat.replace(":splat", "*")):
                    for k, v in want.items():
                        if hdrs.get(k) != v:
                            print("HEADER %s on /%s: served %r" % (k, rel, hdrs.get(k)))
                            ok = False
        rd = os.path.join(src, "_redirects")
        rt = open(rd, "rb").read() if os.path.exists(rd) else b""
        if hashlib.sha256(rt).hexdigest() != listed.get("_redirects") or rt.decode() != REDIRECTS:
            print("the _redirects given isn't this build's")
            ok = False
    else:
        print("headers not checked: set TP_BUILD_DIR to the build folder (dist/pages) to check them too")
        ok = False
    # the routes a phone opens, as served: Pages applies _redirects (and any Function) to them, so each is fetched
    # and must be the build's own phone page, never one a changed rule serves (round 23 fix reviewer L5). Redirects
    # aren't followed blindly: only the build's own (/ to /phone/), on this origin; and each route answers with the
    # headers _headers sets on its path, with no Refresh (round 24 fix reviewer L1)
    from urllib.parse import urljoin, urlsplit

    class NoFollow(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    opener = urllib.request.build_opener(NoFollow)
    origin = urlsplit(base)[:2]
    page = listed.get("phone/index.html")
    for route, hop in (("", "/phone/"), ("phone/", None), ("phone/pair", None)):
        url, path = base.rstrip("/") + "/" + route, "/" + route
        try:
            try:
                r = opener.open(url, timeout=30)
            except urllib.error.HTTPError as e:
                if not (300 <= e.code < 400 and hop):
                    raise
                to = urljoin(url, e.headers.get("Location", ""))
                u = urlsplit(to)                     # exactly the build's own: no query or fragment (r25 L6)
                if u[:2] != origin or u.path != hop or u.query or u.fragment or "#" in e.headers.get("Location", ""):
                    print("ROUTE /%s redirects to %s, not this build's %s on this origin" % (route, to, hop))
                    ok = False
                    continue
                url, path = to, hop
                r = opener.open(url, timeout=30)
            data, hdrs = r.read(), {k.lower(): v for k, v in r.headers.items()}
        except Exception as e:
            print("ROUTE /%s: %s" % (route, type(e).__name__))
            ok = False
            continue
        if hashlib.sha256(data).hexdigest() != page:
            print("ROUTE /%s isn't the build's phone page" % route)
            ok = False
        if "refresh" in hdrs:
            print("ROUTE /%s carries a Refresh header" % route)
            ok = False
        for pat, want in rules:
            if fnmatch.fnmatch(path, pat.replace(":splat", "*")):
                for k, v in want.items():
                    if hdrs.get(k) != v:
                        print("HEADER %s on %s: served %r" % (k, path, hdrs.get(k)))
                        ok = False
    print(("every file and header served is this build: %s" if ok else "NOT this build (%s)") % last)
    return 0 if ok else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--check"]:
        if len(sys.argv) != 4:
            sys.exit("usage: build_pages.py --check URL BUILDHASH (the hash printed when you built)")
        sys.exit(check(sys.argv[2], sys.argv[3]))
    main(sys.argv[1])
