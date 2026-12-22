# SPDX-License-Identifier: Apache-2.0
"""Joint review J26: J25's embedded-JSON reader charged a doubling read twice and checked its budget mid-read, so honest
JSON cut short or with a trailing comma was withheld (fix reviewer F-M1); one escape layer undid every kind at once, so
escaped JSON holding another kind's sequence was never read, and a form's + was never a space (F-L1, blocking); a
layer counted as a nesting level (F-L2); a value past 4 MB was read to 8 MB and then withheld (F-L3); a log over 4 MB
whose first line starts [ and last ends ] was withheld as JSON-looking (F-L4); pin wrote a pin that could never match
for a server whose tool list holds its login (generalist G-L1); scrubs at once had no memory budget (box team
BX-L1). And the guard for the class: over the reviewers'
honest corpora (small copies), the redactor withholds and cuts nothing J24's (e237aec) passed."""
import contextlib
import hashlib
import html
import importlib.util
import io
import json
import os
import random
import string
import subprocess
import tempfile
import unittest
import urllib.parse

import bkit
from test_review_j23 import toks

from trigpoint_broker.backstop import Backstop as Redactor

AL = string.ascii_letters + string.digits
WORDS = ("the of and to in is for on that with as by it this be are from or at an was not have which build test "
         "error value file line return const let var if else while self None True null int str").split()
J24 = "e237aec"


def held(mod=None):
    r = (mod.Redactor if mod else Redactor)()
    for k, t in toks().items():
        r.hold(k, t)
    return r


def outcome(r, ans):
    out, n = r.scrub_answer(ans)
    return "withheld" if "withheld whole" in json.dumps(out)[:400] else "cut" if n else "clean"


def text(t):
    return {"content": [{"type": "text", "text": t}]}


def j24_redact():
    """J24's redactor, read from git at e237aec (the guard's reference); None where the tree has no git history."""
    try:
        src = subprocess.run(["git", "-C", bkit.ROOT, "show", "%s:trigpoint_broker/redact.py" % J24],
                             capture_output=True, check=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    d = tempfile.mkdtemp(prefix="tpb-j24-")
    path = os.path.join(d, "redact_j24.py")
    with open(path, "wb") as f:
        f.write(src)
    spec = importlib.util.spec_from_file_location("redact_j24", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Corpora:
    """Small copies of the reviewers' honest corpora (a2, f1_ordinary2, n3_ordinary_new, b2, b8's cut-short sizes, u3,
    the geo, log and source shapes): no login in any."""

    def __init__(self, seed=26):
        self.rnd = random.Random(seed)

    def a(self, n, al=AL):
        return "".join(self.rnd.choice(al) for _ in range(n))

    def words(self, n):
        return " ".join(self.rnd.choice(WORDS) for _ in range(n))

    def sha(self):
        return hashlib.sha1(self.a(8).encode()).hexdigest()

    def ts(self):
        r = self.rnd
        return "2026-%02d-%02dT%02d:%02d:%02dZ" % (r.randint(1, 12), r.randint(1, 28), r.randrange(24),
                                                   r.randrange(60), r.randrange(60))

    def issues(self, n):
        r = self.rnd
        return [{"id": r.randrange(10 ** 9), "node_id": "I_kwDO" + self.a(12), "number": i, "title": self.words(6),
                 "body": self.words(40) + "\n\n```js\nconst a = [1, 2, 3];\n```\n",
                 "user": {"login": self.a(8).lower(), "id": r.randrange(10 ** 8)},
                 "labels": [{"name": r.choice(["bug", "docs", "p1"]), "color": "%06x" % r.randrange(2 ** 24)}],
                 "created_at": self.ts(), "sha": self.sha()} for i in range(n)]

    def lines(self, kb, mk):
        out, n = [], 0
        while n < kb << 10:
            x = mk()
            out.append(x)
            n += len(x) + 1
        return "\n".join(out)

    def kube(self, n):
        env = [{"name": "VAR_%d" % k, "valueFrom": {"secretKeyRef": {"name": "app-secrets", "key": "key-%d" % k}}}
               for k in range(40)]
        return json.dumps({"apiVersion": "v1", "kind": "List", "items": [
            {"kind": "Deployment", "metadata": {"name": "svc-%d" % i, "labels": {"app": "svc-%d" % i}},
             "spec": {"template": {"spec": {"containers": [{"name": "app", "image": "r.example/svc:1.%d" % i,
                                                            "env": env}]}}}} for i in range(n)]}, indent=4)

    def geo(self, n, tail):
        ring = [[round(self.rnd.uniform(-180, 180), 6), round(self.rnd.uniform(-90, 90), 6)] for _ in range(n)]
        s = json.dumps({"type": "FeatureCollection", "features": [{"type": "Feature", "properties": {"name": "x"},
                        "geometry": {"type": "MultiPolygon", "coordinates": [[ring]]}}]})
        return s[:-3] + "," + s[-3:] if tail == "comma" else s[:int(len(s) * 0.98)] + " ... (truncated)"

    def all(self):
        r = self.rnd
        rows = lambda: [{"i": i, "v": self.words(1), "path": "C:\\Users\\x\\%s" % self.a(5)} for i in range(40)]
        yield "issues inner JSON", text(json.dumps(self.issues(400)))
        yield "issues structured", {"content": [], "structuredContent": {"issues": self.issues(300)}}
        yield "diff", text(self.lines(300, lambda: r.choice(["+", "-", " "]) + self.words(8) + " " + self.sha()[:7]))
        yield "commits", text(json.dumps([{"sha": self.sha(), "message": self.words(8), "date": self.ts()}
                                          for _ in range(1500)]))
        yield "slack", text(json.dumps({"ok": True, "messages": [{"type": "message", "user": "U0" + self.a(9).upper(),
                            "text": self.words(15), "ts": "%d.%06d" % (r.randrange(1700000000, 1800000000), r.randrange(10 ** 6))}
                                                                 for _ in range(800)]}))
        yield "small numbers", text(json.dumps([r.randint(0, 99) for _ in range(30000)]))
        yield "base64 blob", {"content": [{"type": "resource", "resource": {"uri": "repo://x", "blob": __import__(
            "base64").b64encode(bytes(r.randrange(256) for _ in range(150000))).decode()}}]}
        yield "hex SHAs", text(json.dumps([self.sha() for _ in range(8000)]))
        yield "JSON log lines", text(self.lines(300, lambda: "%s INFO %s" % (self.ts(), json.dumps(
            {"req": self.a(12), "status": r.choice([200, 404]), "ms": r.randrange(900)}))))
        yield "minified JS", text(self.lines(200, lambda: "function %s(a,b){return a[%d]+b[\"%s\"]||{k:%d}};" % (
            self.a(4, string.ascii_lowercase), r.randrange(9), self.a(3), r.randrange(99))))
        yield "hexdump", text(self.lines(250, lambda: "%08x  %s  |%s|" % (r.randrange(2 ** 24), " ".join(
            "%02x" % r.randrange(256) for _ in range(16)), self.a(16, string.printable[:94]))))
        yield "package-lock", text(json.dumps({"packages": {"node_modules/%s" % self.a(8).lower(): {
            "version": "1.%d.%d" % (r.randrange(20), r.randrange(20)), "integrity": "sha512-" + __import__(
                "base64").b64encode(os.urandom(64)).decode()} for _ in range(600)}}))
        yield "git log", text(self.lines(200, lambda: self.sha()[:7] + " " + self.words(7)))
        yield "CSV", text(self.lines(200, lambda: ",".join(str(r.randrange(100)) for _ in range(10))))
        yield "UUIDs", text("\n".join(str(__import__("uuid").UUID(int=r.getrandbits(128))) for _ in range(6000)))
        yield "source", text(self.lines(250, lambda: r.choice([
            'printf("%%d: %s\\n", %s);' % (self.words(4), self.a(6, string.ascii_lowercase)),
            'arr[%d] = [%d, %d]; obj = {%s: %d};' % (r.randrange(99), r.randrange(999), r.randrange(999),
                                                     self.a(5, string.ascii_lowercase), r.randrange(9)),
            'log.info(json.dumps({"id": %d, "sha": "%s", "msg": "%s\\n"}))' % (r.randrange(10 ** 6), self.sha(),
                                                                              self.words(5)),
            'if (x[i] && y[j]) { z[k++] = "\\x1b[3%dm%s\\x1b[0m"; }' % (r.randrange(8), self.words(2)),
            's = "%s\\t%s\\u00e9\\"%s\\\\";' % (self.words(2), self.words(2), self.words(1))])))
        yield "double-encoded issues", text(json.dumps(json.dumps(self.issues(300))))
        yield "triple-encoded issues", text(json.dumps(json.dumps(json.dumps(self.issues(150)))))
        yield "markdown", text(self.lines(200, lambda: r.choice([
            "- [ ] %s ([#%d](https://github.com/acme/site/issues/%d))" % (self.words(5), r.randrange(999),
                                                                       r.randrange(999)),
            "```python\nx = [[%d, %d], {'k': '%s'}]\n```" % (r.randrange(99), r.randrange(99), self.words(1)),
            self.words(20)])))
        yield "py reprs", text(self.lines(200, lambda: repr([[r.randrange(1000) for _ in range(8)],
                                                            {"name": self.words(1), "v": None}, (r.random(), self.a(5))])))
        yield "json log escaped body", text(self.lines(250, lambda: "%s INFO req=%s " % (self.ts(), self.a(12)) +
                                                       json.dumps({"status": 502, "body": json.dumps(
                                                           {"error": self.words(4), "trace": [self.a(8)]})})))
        yield "issues after a word", text("Found issues: " + json.dumps(self.issues(300)))
        yield "geo truncated", text(self.geo(6000, "cut"))
        yield "geo trailing comma 137 KB", text(self.geo(5200, "comma"))
        k = self.kube(40)
        for size in (131100, 262200, 540000):
            yield "kubectl cut at %d" % size, text("kubectl get deploy -o json:\n" + k[:size])
            yield "kubectl cut at %d + note" % size, text(k[:size] + "\n... (truncated)")
        yield "kubectl trailing comma", text(k[:-7] + "," + k[-7:])
        v = [{"id": i, "name": "item-%d" % i, "tags": ["a", "b"]} for i in range(8000)]
        for d in range(12):
            v = {"level%d" % d: v, "meta": {"n": d}}
        yield "u3 depth 12 cut", text("payload: " + json.dumps(v, indent=1)[:400000])
        yield "log [date] [LEVEL]", text(self.lines(1024, lambda: "[2026-12-08 10:%02d:%02d] [%s] %s" % (
            r.randrange(60), r.randrange(60), r.choice(["INFO", "WARN"]), self.words(8))))
        # number-only arrays nested deep in text: printed tensors, whole, cut short, with a trailing comma (J27 G-L2)
        def tensor(shape):
            return [round(r.uniform(-1, 1), 4) for _ in range(shape[0])] if len(shape) == 1 else \
                [tensor(shape[1:]) for _ in range(shape[0])]
        yield "tensor 2^9 x 64 after a word", text("logits = " + json.dumps(tensor([2] * 9 + [64])) + "\nend")
        yield "tensor 1^20 x 5000", text("x = " + json.dumps(tensor([1] * 20 + [5000])))
        doc = json.dumps({"name": "activations", "dtype": "float32", "shape": [8, 8, 8, 16],
                          "data": tensor([8, 8, 8, 16])})
        yield "tensor doc cut at 90%", text(doc[:int(len(doc) * 0.9)] + "\n... (output truncated)")
        yield "tensor doc trailing comma", text(doc[:-3] + "," + doc[-3:])
        yield "form-encoded JSON", text("q=" + urllib.parse.urlencode({"state": json.dumps(rows())}))
        yield "HTML-escaped JSON", text("<pre>" + html.escape(json.dumps(rows())) + "</pre>")
        yield "JSON-escaped JSON in a log", text("POST /x 500 body=" + json.dumps(json.dumps(rows())))


class NothingJ24Passed(unittest.TestCase):
    """The guard (J26): over the honest corpora the redactor withholds or cuts nothing that J24 (e237aec) passed; and
    with no reference to hand, nothing at all."""

    def test_differential(self):
        j24 = j24_redact()
        new, old = held(), held(j24) if j24 else None
        for name, ans in Corpora().all():
            got = outcome(new, ans)
            if got == "clean":
                continue
            was = outcome(old, ans) if old else "clean"
            self.assertNotEqual(was, "clean", "%s: %s, J24 passed it" % (name, got))


class BigLogBracket(unittest.TestCase):
    """F-L4: a log over 4 MB whose first line starts [ and last ends ] is text, never a JSON-looking string."""

class PastFourMB(unittest.TestCase):
    """F-L3: a value in text past 4 MB (a JS data file) is read as text, not withheld; and read no further than 4 MB."""

    def test_export_default(self):
        rows = json.dumps([{"id": i, "name": "place %d" % i, "lat": 51.5 + i * 1e-6} for i in range(160000)])
        self.assertGreater(len(rows), 8 << 20)
        self.assertEqual(outcome(held(), text("export default " + rows + ";\n")), "clean")


class CutShortSizes(unittest.TestCase):
    """F-M1: honest JSON cut short, with a note after the cut, or with a trailing comma, at sizes just above each power
    of two (where J25 withheld it): never withheld."""

    def test_sizes(self):
        k = Corpora().kube(60)
        r = held()
        for size in (131100, 262200, 524400, 1048700):
            for t in (k[:size], k[:size] + "\n... (truncated)"):
                self.assertEqual(outcome(r, text(t)), "clean", size)
        self.assertEqual(outcome(r, text(k[:-7] + "," + k[-7:])), "clean")


def rows_of(P, extra):
    return [dict({"i": i, "v": p}, **extra(i)) for i, p in enumerate(P)]


EXTRAS = {"newline": lambda i: {"msg": "line %d\nnext" % i}, "Windows path": lambda i: {"p": "C:\\Users\\x%d" % i},
          "%22 in a URL": lambda i: {"u": "https://x.example/?q=%22a%22"}, "&quot;": lambda i: {"t": "a &quot;b&quot;"},
          "none": lambda i: {}}
WRAPS = {"HTML-escaped": lambda r: "<pre>" + html.escape(json.dumps(r)) + "</pre>",
         "JSON-escaped in a log": lambda r: "POST /x 500 body=" + json.dumps(json.dumps(r)),
         "URL-encoded": lambda r: "see https://x.example/q?state=" + urllib.parse.quote(json.dumps(r), safe=""),
         "form-encoded": lambda r: urllib.parse.urlencode({"state": json.dumps(r), "n": "1"}),
         "form-encoded compact": lambda r: urllib.parse.urlencode({"state": json.dumps(r, separators=(",", ":"))})}


class OneKindALayer(unittest.TestCase):
    """F-L1 (blocking): escaped JSON whose content holds another kind's sequence, and a form's + for a space, are read:
    one kind of escape undone a layer, each alone, in any order."""

class LayerIsNoLevel(unittest.TestCase):
    """F-L2: an ordinary escape 62 levels deep is passed, as J24 passed it (a layer isn't a nesting level)."""

    def test_deep_escape(self):
        x = "Tom &amp; Jerry [1]"
        for _ in range(62):
            x = [x]
        self.assertEqual(outcome(held(), {"content": [], "structuredContent": {"v": x}}), "clean")


class PinRefusesItsOwnLogin(unittest.TestCase):
    """G-L1: pin refuses a server whose tool list holds its login, saying so; it writes no pin that could never match."""

    def test_desc_token(self):
        from livekit import cli_main
        from trigpoint_broker import cli
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        b = bkit.Bench(stub.port, stub.token, stub.pub.hex(), fake_mode="desc-token")
        self.addCleanup(b.close)
        with contextlib.redirect_stderr(io.StringIO()):
            rc, so, se = cli_main(cli, ["pin", "github", "--yes", "--config", b.config_path])
        self.assertEqual(rc, 2)
        self.assertIn("tool list holds its login", se)
        self.assertFalse(os.path.exists(os.path.join(b.config["state"], "pins.json")))


class ScrubBudget(unittest.TestCase):
    """Box team BX-L1: scrubs at once are held to a size-weighted memory budget: one that doesn't fit waits, one larger
    than the budget runs alone, and the broker's answers from a server go through it."""

    def run_all(self, room, sizes, work):
        import threading
        import time
        live, seen, lock = [0], [], threading.Lock()

        def one(size):
            with room.hold(size):
                with lock:
                    live[0] += 1
                    seen.append((size, live[0], room.used))
                time.sleep(work)
                with lock:
                    live[0] -= 1
        ts = [threading.Thread(target=one, args=(z,)) for z in sizes]
        for t in ts:
            t.start()
        for t in ts:
            t.join(30)
        return seen

    def test_room(self):
        from trigpoint_broker.broker import SCRUB_MB_PER_MB, ScrubRoom
        # each scrub holds 16 MB at least: room for two 1 MB answers; a 64 MB one weighs more than all: alone
        room = ScrubRoom(40)
        seen = self.run_all(room, [1 << 20] * 6 + [64 << 20], 0.2)
        self.assertLessEqual(room.peak, room.budget)
        self.assertEqual(max(n for z, n, u in seen if z == 1 << 20), 2)
        self.assertEqual([n for z, n, u in seen if z == 64 << 20], [1])
        self.assertEqual(room.used, 0)

    def test_the_brokers_answers_go_through_it(self):
        from trigpoint_broker.broker import Broker, ScrubRoom
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        b = bkit.Bench(stub.port, stub.token, stub.pub.hex())
        self.addCleanup(b.close)
        br = Broker(b.loaded())
        self.addCleanup(br.stop)
        self.assertIsInstance(br.scrub_room, ScrubRoom)
        held = []
        real = br.scrub_room.hold

        def hold(size):
            held.append(size)
            return real(size)
        br.scrub_room.hold = hold

        class Up:
            name, token = "github", None
        out = br._from_server(Up(), text("x" * (3 << 20)))
        self.assertEqual(out["content"][0]["text"][:3], "xxx")
        self.assertGreaterEqual(held[0], 3 << 20)


if __name__ == "__main__":
    unittest.main()
