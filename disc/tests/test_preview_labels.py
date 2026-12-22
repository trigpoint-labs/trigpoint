# SPDX-License-Identifier: Apache-2.0
"""The drop audit's items 76 and 77: the parts of v0.1 with no format promise are labelled PREVIEW in SPEC.md, in
the README and in the help of the commands that make or read them. Labels only: no check and no report changes."""
import contextlib
import io
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from trigpoint_disc import cli, leakprobe, verify, witness  # noqa: E402


def _text(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as f:
        return f.read()


def _flat(s):
    return re.sub(r"\s+", " ", s)


def _section(spec, heading):
    """The text of a section from its heading to the next heading of any level."""
    i = spec.index(heading + "\n")
    rest = spec[i + len(heading) + 1:]
    m = re.search(r"^#+ ", rest, re.M)
    return rest[:m.start()] if m else rest


def _help(parser, args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        try:
            parser.parse_args(args + ["--help"])
        except SystemExit:
            pass
    return _flat(out.getvalue())


class PreviewLabels(unittest.TestCase):
    def test_spec_status_note_names_every_preview_part(self):
        spec = _text("SPEC.md")
        note = _flat(spec[spec.index("**PREVIEW in v0.1.**"):spec.index("## 1. What a disc is")])
        for part in ("rollover and archive discs (sections 9.5 and 18.3)", "the sealed-run profile (section 18.2)",
                     "`es256` (section 3.3)", "`approval_pq` by `hss-sha256-h10x2` keys (section 3.3.1)",
                     "`trigpoint-witness` (section 15)", "`trigpoint-leakprobe` (section 20)"):
            self.assertIn(part, note)

    def test_spec_marks_each_where_it_is_defined(self):
        spec = _text("SPEC.md")
        for heading in ("#### 3.3.1 Post-quantum approvals", "### 9.5 Rollover: offloaded rows and archive discs",
                        "## 15. Witnesses", "### 18.2 The sealed-run profile", "### 18.3 The archive profile",
                        "## 20. The leak probe"):
            self.assertTrue(_section(spec, heading).lstrip().startswith("PREVIEW in v0.1"), heading)
        self.assertIn("The three kinds (PREVIEW in v0.1: `es256`", _flat(spec))

    def test_readme(self):
        readme = _flat(_text("README.md"))
        self.assertIn("**PREVIEW in v0.1.**", readme)
        for want in ("- `trigpoint-witness` (PREVIEW in v0.1):", "- `trigpoint-leakprobe` (PREVIEW in v0.1):",
                     "`examples/sealed-run/` (PREVIEW in v0.1):", "with `--kind es256` (PREVIEW in v0.1)",
                     "PREVIEW in v0.1: the sealed-run profile has no format promise in v0.1.",
                     "### 4. Run a witness, and watch the result move PREVIEW in v0.1: `trigpoint-witness`",
                     "### 5. Run the leak probe PREVIEW in v0.1: `trigpoint-leakprobe`",
                     "## Rollover and archive discs PREVIEW in v0.1: rollover"):
            self.assertIn(want, readme)

    def test_command_help(self):
        p = cli.build_parser()
        self.assertIn("PREVIEW in v0.1", _help(p, ["offload"]))
        self.assertIn("PREVIEW in v0.1", _help(p, ["add-pq"]))
        self.assertIn("es256 (ECDSA P-256; PREVIEW in v0.1, no format promise)", _help(p, ["keygen"]))
        roles = _help(p, ["roles"])
        self.assertIn("PREVIEW in v0.1, no format promise: set or replace the pq key", roles)
        self.assertIn("PREVIEW in v0.1: the decision items", roles)
        top = _help(p, [])
        self.assertIn("PREVIEW in v0.1, no format promise: write an archive", top)
        self.assertIn("PREVIEW in v0.1, no format promise: put an HSS signature", top)
        self.assertIn("PREVIEW in v0.1, no format promise: an archive disc", _help(verify.build_parser(), []))
        self.assertIn("PREVIEW in v0.1: no promise about its state folder or its commands",
                      _help(witness.build_parser(), []))
        self.assertIn("PREVIEW in v0.1: no promise about its options, report or exit statuses",
                      _help(leakprobe._parser(), []))


if __name__ == "__main__":
    unittest.main()
