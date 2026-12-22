# SPDX-License-Identifier: Apache-2.0
"""The root documents and workflows: the README's first screen, one limit sentence in two places, the question and
the mission, no promise of Python 3.10, no broker in the docs that guide a reader, and every action pinned."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def text(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def flat(s):
    return re.sub(r"\s+", " ", s).strip()


QUESTION = "**Is it still the agent you signed off on, and is it getting better at the job?**"
LIMIT = ("The lock is aimed at the agent, not at whoever has root on the box. Root, the daemon's user and "
         "whoever holds the log key can rewrite what is on that machine; only what left it (a witness's "
         "cosignature, a checkpoint someone else holds, an export) shows that they did.")
BROKER = os.path.isdir(os.path.join(ROOT, "broker"))          # the tree assemble.sh built with a broker part
MISSION = ("anyone who has to rely on an agent can check what it did, which limits stopped it and what changed, without "
           "taking the operator's word or ours.")


@unittest.skipUnless(os.path.isfile(os.path.join(ROOT, "README.md")), "no root README here")
class RootDocs(unittest.TestCase):
    def test_first_screen(self):
        """The question, three lines on what is different, the limit sentence, and nothing else."""
        readme = text("README.md")
        first = readme[readme.index("\n") + 1:readme.index("\n## ")].strip()
        parts = first.split("\n\n")
        self.assertEqual(parts[0], QUESTION)
        self.assertEqual(len(re.findall(r"^- \*\*", parts[1], re.M)), 3)
        self.assertEqual(flat(parts[2]), LIMIT)
        self.assertEqual(len(parts), 3)

    def test_mission_and_what_v01_answers(self):
        readme = flat(text("README.md"))
        self.assertIn(MISSION, readme)
        self.assertIn("v0.1 answers the first half of the question", readme)
        self.assertIn("is designed in", readme)
        self.assertIn("but not shown yet", readme)

    def test_one_limit_sentence(self):
        """The README and KNOWN_LIMITS.md carry the same limit, word for word."""
        self.assertIn(LIMIT, flat(text("KNOWN_LIMITS.md")))

    def test_python_311(self):
        for doc in ("README.md", "AGENTS.md", "CONTRIBUTING.md"):
            self.assertNotIn("3.10 or later", flat(text(doc)), doc)
        self.assertIn("Python 3.11 or later", flat(text("README.md")))
        self.assertIn("Python 3.11 or later", flat(text("AGENTS.md")))

    def test_no_marker_left(self):
        """assemble.sh took out every broker:/nobroker: block marker, in the docs, the workflows and the allow file."""
        names = ["README.md", "AGENTS.md", "CONTRIBUTING.md", "SECURITY.md", "KNOWN_LIMITS.md",
                 os.path.join("tools", "scan_allow.txt")]
        wf = os.path.join(ROOT, ".github", "workflows")
        names += [os.path.join(".github", "workflows", n) for n in os.listdir(wf)] if os.path.isdir(wf) else []
        for name in names:
            self.assertNotRegex(text(name), r"broker:(begin|end)", name)

    @unittest.skipIf(BROKER, "the tree holds the broker")
    def test_no_broker_in_the_guides(self):
        """Without the broker: the guides don't name it; README and KNOWN_LIMITS.md name it only to say it comes
        after this release."""
        for doc in ("AGENTS.md", "CONTRIBUTING.md", "SECURITY.md"):
            self.assertNotIn("broker", text(doc).lower(), doc)
        self.assertEqual(flat(text("README.md")).lower().count("broker"), 1)
        self.assertIn("the tool broker, which comes after this release", flat(text("README.md")))
        self.assertIn("**The broker**, which would hold service logins and run their MCP servers apart from the agent: "
                      "a fast follow.", flat(text("KNOWN_LIMITS.md")))

    @unittest.skipUnless(BROKER, "the tree holds no broker")
    def test_the_broker_form(self):
        """With the broker: its row (a preview, GitHub and Slack only), the sentence on what it adds, its limits, its
        suite, and no line saying it comes later."""
        readme, limits = flat(text("README.md")), flat(text("KNOWN_LIMITS.md"))
        self.assertIn("| [`broker/`](broker/README.md) | The tool broker (GitHub and Slack only):", readme)
        self.assertIn("With the broker in front of the agent's MCP servers, ask-every-time approvals work for "
                      "harnesses that use MCP tools (run with Hermes, Claude Code, LangGraph, the OpenAI Agents SDK and "
                      "Strands), and the services' logins are added on the way out by a forwarder the agent can't use.",
                      readme)
        self.assertIn("PREVIEW: `daemon/`, its box install with `door/`, and `broker/`.", readme)
        for doc in ("README.md", "KNOWN_LIMITS.md", "AGENTS.md", "CONTRIBUTING.md"):
            low = flat(text(doc)).lower()
            for never in ("comes after this release", "a fast follow", "wait for the broker", "claude code only"):
                self.assertNotIn(never, low, doc)
        self.assertIn("by its request id for half an hour, and for at most the last 1,000 ids", limits)
        for want in ("## The tool broker (`broker/`,", "`get_job_logs`", "The backstop catches whole logins only.",
                     "by exact match", "(a chunked upload) is refused", "over 32 MB",
                     "for the whole call, an ask's wait included", "gets no keep-alive",
                     "Tool-call approvals cover MCP tools only.", "for harnesses that use MCP tools (run with Hermes, "):
            self.assertIn(want, limits)
        self.assertIn("broker/README.md#tests", text("AGENTS.md"))
        self.assertIn("TRIGPOINT_DAEMON=$PWD/../../daemon", text("CONTRIBUTING.md"))
        self.assertIn("\n  broker:\n", text(os.path.join(".github", "workflows", "ci.yml")))
        self.assertIn("for part in disc daemon door broker; do", text(os.path.join(".github", "workflows", "release.yml")))

    def test_door_and_preview(self):
        """The door is named with its glossary line; the daemon and its box install are a preview; nothing the drop
        doesn't ship is promised (phone approvals come after the first release)."""
        for doc in ("README.md", "KNOWN_LIMITS.md", "SECURITY.md"):
            self.assertIn("the part of the daemon that holds the model key", flat(text(doc)), doc)
        readme = flat(text("README.md"))
        self.assertIn("PREVIEW: `daemon/`, its box install with `door/`, and `broker/`." if BROKER else
                      "PREVIEW: `daemon/`, and its box install with `door/`.", readme)
        self.assertIn("Approvals from a phone are coming after the first release.", readme)
        for doc in ("README.md", "AGENTS.md", "KNOWN_LIMITS.md"):
            low = flat(text(doc)).lower()
            for never in ("paired phone", "quiet hour", "one command or a container", "16 of 16"):
                self.assertNotIn(never, low, doc)

    def test_step_7_uses_lift_show(self):
        agents = text("AGENTS.md")
        self.assertIn("trigpoint-daemon lift show --state dstate --out lift.decision.json", agents)
        self.assertNotIn("_call(", agents)


    def test_box_install_and_limits(self):
        """The box install is the door's README's; the limits the drop names are stated, the approvals line among
        them."""
        install = "door/README.md#install-on-a-fresh-ubuntu-2404-box-beside-the-daemon"
        for doc in ("README.md", "KNOWN_LIMITS.md", "AGENTS.md"):
            self.assertIn(install, text(doc), doc)
        limits = flat(text("KNOWN_LIMITS.md"))
        for want in ("`trigpoint-disc approve` doesn't sign lifts", "no command that exports a running daemon's disc",
                     "`missing_usage_usd` (US$0.05 by default)", "the 95th percentile of what the job's last 50 calls",
                     "v0.1 has no general reflection runner", "a job's run limits, from its observed usage",
                     "additions to the tool list, from calls it refused", "isn't marked non-dumpable", "`/var/lib/trigpoint-door`"):
            self.assertIn(want, limits)
        if not BROKER:
            for want in ("still mention the broker", "The full box install in daemon/DEPLOY.md needs it",
                         "Tool-call approvals work with Claude Code only.",
                         "Other harnesses, and networked tools, wait for the broker.",
                         "so the signed tool list there governs only tools that need no network"):
                self.assertIn(want, limits)
        self.assertIn('A tool marked "ask every time" in the signed tool list is held until the owner allows it, '
                      "once, on the daemon's local page or with an approval signed elsewhere with an approver key "
                      "file (recorded with `trigpoint-daemon owner-approval`); with no answer it is refused.", limits)
        self.assertIn("the owner adds the page's passkey as an approver with the owner key", limits)
        self.assertIn("the larger of the signed `call_hold_cents` (US$0.05 by default)", limits)
        for want in ("**The door's own probe calls.**", "`brain.probes`", "count against no cap and aren't rows on the record",
                     "**The door's wall is checked at each start, not between starts.**",
                     "don't enable Ubuntu's stock `nftables.service` for it"):
            self.assertIn(want, limits)
        for want in ("**Rows are bounded.**", "up to 50 a pause", "The paused count is saved every 25th count",
                     "entries past about 10,000 aren't counted",
                     "**A refusal the operating system makes isn't a row.**",
                     "`nft list table inet trigpoint_door_wall`", "cache writes are counted about 20% under their cost",
                     "every model call the door makes is a row with its cost",
                     "**The wall's check names the users `agent` and `trigpoint-egress`.**", "**The door's wall comes down at shutdown.**",
                     "a process of the agent's user that ignores SIGTERM"):
            self.assertIn(want, limits)
        # the delta review of 16 Dec (L-7): with the broker, a forwarder's report can count many at once, so a crash
        # during a pause can lose more than 24; without it, up to 24
        if BROKER:
            self.assertIn("`nft list counter inet trigpoint agent_refused`", limits)
            self.assertIn("can lose more than 24 of them", limits)
            self.assertNotIn("can lose up to 24 of them", limits)
        else:
            self.assertIn("can lose up to 24 of them", limits)
            self.assertNotIn("forwarder", limits)
        self.assertNotIn("in the door's log", flat(text("SECURITY.md")))
        self.assertNotIn("APPROVALS_LINE", limits)


DOCS = ("README.md", "KNOWN_LIMITS.md", "AGENTS.md", "CONTRIBUTING.md", "SECURITY.md")
WAVE1 = ("Hermes", "Claude Code", "OpenClaw", "LangGraph", "the OpenAI Agents SDK", "Strands")


def prose(doc):
    """A doc's prose, flattened: code blocks, code spans and HTML comments taken out."""
    t = re.sub(r"```.*?```", " ", text(doc), flags=re.S)
    t = re.sub(r"<!--.*?-->", " ", t, flags=re.S)
    return flat(re.sub(r"`[^`\n]*`", "``", t))


@unittest.skipUnless(os.path.isfile(os.path.join(ROOT, "README.md")), "no root README here")
class Words(unittest.TestCase):
    """The words decision of 11 Dec: the agent community's own terms; the format's names (`brain`, `papers`)
    only in code and in the one line that says what they mean; no verdict words."""

    def test_community_terms(self):
        for doc in DOCS:
            p = prose(doc)
            for word in ("brain", "brains", "body", "bodies", "paper", "papers", "fence", "re-fit"):
                self.assertNotRegex(p, r"(?i)\b%s\b" % re.escape(word), doc)
        for doc in ("README.md", "AGENTS.md"):
            self.assertIn("The disc's format calls the model `brain` and the instructions `papers`", flat(text(doc)))

    def test_no_verdict_words(self):
        allowed = [r"\b(hold|holds|held) (its|the|a|an|every|at most|us\$|it\b|"
                   r"service logins)", r"(never|not) holds? (its|an|the)\b", r"(else|it) holds\b", r"their holds\b",
                   r"\bis held until\b"]
        for doc in DOCS:
            p = prose(doc)
            low = p.lower()
            spans = [m.span() for a in allowed for m in re.finditer(a, low)]
            for m in re.finditer(r"\b(hold|holds|held|holding)\b", low):
                self.assertTrue(any(a <= m.start() < b for a, b in spans), "%s: ...%s..." % (
                    doc, p[max(0, m.start() - 50):m.end() + 30]))
            for gone in ("what " + "holds today", "everything " + "holds", "which limits " + "held"):
                self.assertNotIn(gone, low, doc)
            self.assertNotRegex(p, r"\b(HE" + r"LD|DEN" + r"IED)\b", doc)

    def test_harness_lists_in_wave_one_order(self):
        """Where a doc names two or more harnesses, they come in the order they were first run; Eliza and Letronna are
        not named, and no list of what was run names OpenClaw (the broker's runs didn't cover it)."""
        for doc in DOCS:
            p = prose(doc)
            self.assertNotRegex(p, r"\b(Eliza|Letronna)\b", doc)
            for sentence in re.split(r"(?<=[.;:])\s", p):
                seen = [(sentence.find(h), h) for h in WAVE1 if h in sentence]
                if len(seen) >= 2:
                    order = [h for _, h in sorted(seen)]
                    self.assertEqual(order, [h for h in WAVE1 if h in order], "%s: %s" % (doc, sentence))
                    if "run with" in sentence:
                        self.assertNotIn("OpenClaw", sentence, doc)


@unittest.skipUnless(os.path.isdir(os.path.join(ROOT, ".github", "workflows")), "no workflows here")
class Workflows(unittest.TestCase):
    @unittest.skipUnless(os.path.isdir(os.path.join(ROOT, "door", "tests")), "no door/ here")
    def test_ci_runs_door_tests_that_exist(self):
        ci = text(os.path.join(".github", "workflows", "ci.yml"))
        block = ci[ci.index("\n  door:\n"):ci.index("\n  golden:\n")]
        names = re.search(r"for t in (.*?); do", block, re.S).group(1).replace("\\", " ").split()
        self.assertGreater(len(names), 10)
        for n in names:
            self.assertTrue(os.path.isfile(os.path.join(ROOT, "door", "tests", n + ".py")), n)

    def test_every_action_is_pinned_to_a_commit(self):
        """Each `uses:` names a full 40-hex commit id, with the tag it was resolved from in a comment."""
        seen = 0
        wf = os.path.join(ROOT, ".github", "workflows")
        for name in sorted(os.listdir(wf)):
            for n, line in enumerate(text(os.path.join(".github", "workflows", name)).splitlines(), 1):
                m = re.search(r"\buses:\s*(\S+)(.*)$", line)
                if not m:
                    continue
                seen += 1
                self.assertRegex(m.group(1), r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$", "%s:%d" % (name, n))
                self.assertRegex(m.group(2), r"^\s+#\s*v\d", "%s:%d: the tag in a comment" % (name, n))
        self.assertGreater(seen, 10)


if __name__ == "__main__":
    unittest.main()
