# SPDX-License-Identifier: Apache-2.0
"""The example agent disc (examples/agent/) and the README's walk-through (PREREG D11, D12, item 5).

- tools/make_example_agent.py rebuilds the shipped files byte for byte;
- the example checks as the README says, and holds what examples/agent/README.md says it holds;
- the README's walk-through runs as written (tools/walkthrough_check.sh, without the network step), and a README
  that has drifted from the code is caught.
"""
import importlib.util
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import jcs, note

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE = os.path.join(ROOT, "examples", "agent")
SHIPPED = ("example-agent.disc", "owner.vkey", "witness.vkey")


def _load_maker():
    spec = importlib.util.spec_from_file_location("make_example_agent", os.path.join(ROOT, "tools",
                                                                                    "make_example_agent.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rb(path):
    with open(path, "rb") as f:
        return f.read()


class ExampleAgent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.maker = _load_maker()
        cls.data = _rb(os.path.join(EXAMPLE, "example-agent.disc"))
        cls.owner = _rb(os.path.join(EXAMPLE, "owner.vkey")).decode().strip()
        cls.witness = _rb(os.path.join(EXAMPLE, "witness.vkey")).decode().strip()

    def check(self, **kw):
        disc, rep = checker.read_export(self.data)
        return checker.check(disc, rep, **kw)

    def test_rebuilds_byte_identically(self):
        out = tempfile.mkdtemp(prefix="tp-example-test-")
        try:
            self.maker.build(out)
            self.assertEqual(sorted(os.listdir(out)), sorted(SHIPPED))
            for name in SHIPPED:
                with self.subTest(name=name):
                    self.assertEqual(_rb(os.path.join(out, name)), _rb(os.path.join(EXAMPLE, name)))
        finally:
            shutil.rmtree(out, ignore_errors=True)

    def test_ships_no_private_key(self):
        names = sorted(os.listdir(EXAMPLE))
        self.assertEqual(names, sorted(SHIPPED + ("README.md",)))
        for name in names:
            b = _rb(os.path.join(EXAMPLE, name))
            for mark in (b"PRIVATE+KEY", b"PRIVATE KEY", b"OPENSSH"):
                self.assertNotIn(mark, b, name)

    def test_verdicts(self):
        self.assertEqual(self.check().result, "unanchored")
        self.assertEqual(self.check(owner=self.owner).result, "consistent-unwitnessed")
        rep = self.check(owner=self.owner, witnesses=[self.witness])
        self.assertEqual((rep.result, rep.failures, rep.diverged), ("consistent-unwitnessed", [], []))
        # A first sighting: the witness alone anchors the record log, not the other two.
        rep = self.check(witnesses=[self.witness])
        self.assertEqual({k: v.status for k, v in rep.logs.items()},
                         {"record": "consistent-unwitnessed", "lock": "unanchored", "growth": "unanchored"})
        other = note.Verifier("trigpoint/example-agent/owner", note.ed25519.public_key(b"\x01" * 32)).vkey()
        self.assertEqual(self.check(owner=other).result, "diverged")

    def test_holds_what_its_readme_says(self):
        disc, rep = checker.read_export(self.data)
        m = jcs.loads(disc.manifest)
        self.assertEqual((m["disc"], m["profile"], m["public"]), ("example-agent", "agent", False))
        self.assertEqual(sorted(m["papers"]), ["keeps.md", "reaches-for.md", "stands-for.md"])
        rows = {log: [jcs.loads(x) for x in disc.members["logs/%s.jsonl" % log].split(b"\n") if x]
                for log in ("record", "lock", "growth")}
        g = [(r["type"], r["data"]["id"]) for r in rows["growth"]]
        self.assertEqual(g, [("propose", "keep-meeting-dates"), ("accept", "keep-meeting-dates"),
                             ("propose", "reminder-mail")])           # one accepted, one pending
        self.assertEqual(rows["growth"][2]["data"].get("via"), "reflection")
        seals = [r["data"] for r in rows["record"] if r["type"] == "seal"]
        self.assertEqual(len(seals), 2)
        self.assertNotEqual(seals[0]["papers"], seals[1]["papers"])  # the accepted change, sealed
        for s in seals:
            self.assertEqual(sorted(s), ["brain", "harness", "papers"])
        self.assertEqual(rows["lock"][0]["type"], "roles")
        changes = [r["data"] for r in rows["lock"] if r["type"] == "change"]
        self.assertEqual([c["target"] for c in changes if c["from"] is None],
                         ["paper:keeps.md", "paper:reaches-for.md", "paper:stands-for.md", "caps", "reflection",
                          "witnesses"])
        carried = [c for c in changes if c["from"] is not None]
        self.assertEqual([(c["target"], c.get("growth")) for c in carried], [("paper:keeps.md",
                                                                               "keep-meeting-dates")])
        self.assertIn("lock/caps.json", disc.members)
        self.assertEqual(m["parts"]["reflection"]["lands_in"], "growth")
        self.assertEqual(m["parts"]["witness"].get("witnesses"), [self.witness])
        cosigned = [p for p, b in disc.members.items() if p.startswith("witness/")
                    and b"\n\xe2\x80\x94 test-witness.example.invalid " in b]
        self.assertEqual(cosigned, ["witness/record/6.note"])           # one cosignature

    def test_example_names_nothing_real(self):
        """The example's own text: plain made-up names only."""
        disc, _ = checker.read_export(self.data)
        text = b"\n".join(disc.members.values()).decode("utf-8") + disc.manifest.decode()
        text += _rb(os.path.join(EXAMPLE, "README.md")).decode()
        self.assertIn("made-up", text)
        for word in re.findall(r"[a-z]+(?:\.[a-z]+)+", text):          # every dotted name is reserved or a file
            self.assertTrue(word.endswith((".invalid", ".md", ".disc", ".vkey", ".py", ".json", ".sig", ".note",
                                           ".jsonl")) or word in ("e.g",), word)


class ReadmeLimits(unittest.TestCase):
    """PREREG D12: the README's "What this does NOT show" holds every item of SPEC.md section 16, and section 16 holds
    the three items D12 names. That the README's copy is word for word is tests/test_limits_sync.py's job; this
    checks only that no item is missing under the README's heading, by its bold lead."""

    @staticmethod
    def section(path, heading):
        with open(os.path.join(ROOT, path), encoding="utf-8") as f:
            text = f.read()
        return re.search(r"\n## (?:\d+\. )?%s\n(.*?)\n## " % re.escape(heading), text, re.S).group(1)

    def test_every_spec_item_is_in_the_readme(self):
        spec = self.section("SPEC.md", "What this does not show")
        readme = self.section("README.md", "What this does NOT show")
        leads = re.findall(r"^- \*\*(.+?)\*\*", spec, re.M)
        self.assertGreaterEqual(len(leads), 10)
        self.assertEqual([x for x in leads if "- **%s**" % x not in readme], [])
        flat = re.sub(r"\s+", " ", spec)
        for must in ("shows what reached the record, not that nothing else happened",
                     "An *unanchored* disc proves only internal consistency",
                     "only as good as the daemon that enforces it",
                     "a disc does not show that it, or any daemon, kept the lock"):
            self.assertIn(must, flat)


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class Walkthrough(unittest.TestCase):
    SCRIPT = os.path.join(ROOT, "tools", "walkthrough_check.sh")

    def run_check(self, *args):
        return subprocess.run(["bash", self.SCRIPT, "--no-network"] + list(args), capture_output=True, text=True,
                              timeout=600)

    def test_readme_walkthrough_runs_as_written(self):
        r = self.run_check()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertRegex(r.stdout, r"walkthrough_check: \d+ of \d+ blocks run \(1 network block skipped\), 0 bad")

    def test_a_drifted_readme_is_caught(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            readme = f.read()
        tmp = tempfile.mkdtemp(prefix="tp-readme-drift-")
        try:
            for old, new in (("result: consistent-unwitnessed\n```", "result: witnessed\n```"),
                             ("--log record --old 1 > record.req", "--log record --old 0 > record.req"),
                             ("wrote again.disc (35840 bytes)", "wrote again.disc (35839 bytes)")):
                with self.subTest(drift=old):
                    self.assertIn(old, readme)
                    path = os.path.join(tmp, "README.md")
                    with open(path, "w", encoding="utf-8") as f:
                        f.write(readme.replace(old, new, 1))
                    r = self.run_check("--readme", path)
                    self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                    self.assertIn("does not match the README", r.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
