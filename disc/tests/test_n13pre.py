# SPDX-License-Identifier: Apache-2.0
"""Before review round 13 (rc19): the whole-place replacement that round 12 left open. A writer took a manifest signed
by a log key that a recorded roles statement replaced as the state to check (an honest change of log key needs it),
so a party with no key could put in the place a disc of its own (its own root, owner key and log key, that log key
signing its manifest, and a last roles statement naming the disc's real log key), and the holder's checkpoint and
sign signed it. Now (ROLE-7) the first checkpoint and sign after a change of log key take such a manifest only when
the holder names the key the change replaced (--former-log-key) and the manifest carries that key's line; every
other writer refuses the place until the change is finished; and once the new key has signed a manifest, the option
is refused as an argument the command cannot use (exit 2)."""
import os
import re
import shutil
import subprocess
import sys
import unittest

from trigpoint_disc import ed25519, fmt, note, place
from trigpoint_disc import roles as R

from . import fixture as F
from .helpers import DiscCase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = os.path.join(ROOT, "SPEC.md")
README = os.path.join(ROOT, "README.md")
DISC = "example-disc"
NEW = F.test_seed("n13pre the new log key")
ATT_OWNER = F.test_seed("n13pre a party with no key: its own owner key")
ATT_LOG = F.test_seed("n13pre a party with no key: its own log key")
OWNER_VKEY = note.Verifier(fmt.owner_key_name(DISC), ed25519.public_key(F.OWNER)).vkey()
LOG_NAME = fmt.manifest_key_name(DISC)


def _text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def flat(t):
    return " ".join(t.split())


def has(case, text, want):
    case.assertIn(flat(want), flat(text))


def hasnt(case, text, want):
    case.assertNotIn(flat(want), flat(text))


def req(spec, rid):
    i = spec.index("- **[%s]**" % rid)
    m = re.compile(r"\n- \*\*\[[A-Z]+-[0-9]+\]\*\*|\n#").search(spec, i + 5)
    return spec[i:m.start() if m else len(spec)]


def section16_item(spec, heading):
    s16 = spec[spec.index("## 16. What this does not show"):]
    s16 = s16[:s16.index("\n## ", 5)]
    i = s16.index("- **%s**" % heading)
    j = s16.find("\n- **", i + 5)
    return s16[i:j if j > 0 else len(s16)]


def run_bin(name, *args):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run([sys.executable, os.path.join(ROOT, "bin", name)] + [str(a) for a in args],
                          capture_output=True, env=env, timeout=600)


def snapshot(d):
    out = {}
    for top, dirs, files in os.walk(d):
        for n in dirs:
            out[os.path.relpath(os.path.join(top, n), d) + "/"] = None
        for n in files:
            p = os.path.join(top, n)
            with open(p, "rb") as f:
                out[os.path.relpath(p, d)] = f.read()
    return out


def result(d, *pins):
    r = run_bin("trigpoint-verify", d, *pins)
    words = [ln[8:] for ln in r.stdout.decode().splitlines() if ln.startswith("result: ")]
    return r.returncode, words[0] if words else None


class KeyChangeCase(DiscCase):
    record_rows = 12
    every = 4

    def setUp(self):
        self.work = self.fresh()
        os.makedirs(self.work)
        k = self.k = {}
        for name, seed, kname in (("log", F.LOG, LOG_NAME), ("new", NEW, LOG_NAME),
                                  ("owner", F.OWNER, fmt.owner_key_name(DISC)),
                                  ("attacker", ATT_LOG, LOG_NAME)):
            s = note.Signer(kname, seed)
            k[name + ".key"] = self.j(name + ".key")
            F._wt(k[name + ".key"], s.skey() + "\n")
            k[name + ".vkey"] = self.j(name + ".vkey")
            F._wt(k[name + ".vkey"], note.Verifier(kname, s.public).vkey() + "\n")
        F._wt(self.j("p.md"), "# A paper\n")
        F._wt(self.j("caps.json"), '{"hosts": 2}')
        F._wt(self.j("lines"), "— witness.example.invalid AAAA\n")
        F._wt(self.j("witness.vkey"), F.witness_vkey() + "\n")

    def j(self, *parts):
        return os.path.join(self.work, *parts)

    def pending(self):
        """An honest place in the middle of a change of log key: the owner's roles statement names NEW; the manifest
        is still the one the former key (F.LOG) signed."""
        d = self.copy()
        r = run_bin("trigpoint-disc", "roles", d, "--log", self.k["new.vkey"], "--owner-key", self.k["owner.key"])
        self.assertEqual(r.returncode, 0, r.stderr)
        return d

    def writers(self, d):
        """Every command that signs with the log key or writes a row, as the holder would run it routinely."""
        k = self.k
        h = "h=" + fmt.digest(b"h")
        return [
            ("trigpoint-disc", "append", d, "--log", "record", "--type", "step", "--data", '{"n":1}'),
            ("trigpoint-disc", "seal", d, "--harness", h, "--brain", h),
            ("trigpoint-disc", "change", d, "--paper", "p.md", "--file", self.j("p.md"), "--owner-key", k["owner.key"]),
            ("trigpoint-disc", "caps", d, "--file", self.j("caps.json"), "--owner-key", k["owner.key"]),
            ("trigpoint-disc", "witnesses", d, "--none", "--owner-key", k["owner.key"]),
            ("trigpoint-disc", "roles", d, "--add-approver", k["attacker.vkey"], "--owner-key", k["owner.key"]),
            ("trigpoint-disc", "propose", d, "--id", "n13", "--file", self.j("p.md"), "--target", "caps"),
            ("trigpoint-disc", "decide", d, "--id", "n13", "--accept", "--owner-key", k["owner.key"]),
            ("trigpoint-disc", "decision", "caps", d, "--file", self.j("caps.json")),
            ("trigpoint-disc", "export", d, self.j("pub-%d.disc" % self.n), "--public", "--log-key", k["new.key"]),
            ("trigpoint-witness", "attach", d, self.j("lines"), "--log", "record", "--witness",
             self.j("witness.vkey")),
        ]

    def assertRefused(self, d, cmd, code=1, words=("ROLE-7",)):
        before = snapshot(d)
        r = run_bin(*cmd)
        err = r.stderr.decode()
        self.assertEqual(r.returncode, code, (cmd, err))
        for w in words:
            self.assertIn(w, err, cmd)
        self.assertEqual(snapshot(d), before, cmd)
        self.assertNotIn("Traceback", err)
        return err


class WholePlaceReplacement(KeyChangeCase):
    """The attack round 12 left open, end to end: a party with no key builds a disc of its own under the same disc id
    (its own root and owner key, its own log key that signs its manifest, and a last roles statement, approved by its
    own owner, naming the holder's real log key) and puts it in the place whole. On rc19 the holder's checkpoint and
    sign signed it; now every writer refuses, exit 1, naming ROLE-7, with nothing signed or written."""

    def replaced(self):
        d = self.copy()
        mine = self.j("theirs-%d" % self.n)
        p = place.Place.create(mine, DISC, ATT_OWNER, ATT_LOG, F.PAPERS, F.CAPS, F.REFLECTION, F.HARNESS, F.BRAIN,
                               F.t(0))
        cur = p.roles_in_force()
        p.change_roles(R.Key("ed25519", ed25519.public_key(F.LOG)), list(cur["owners"].values()),
                       list(cur["approvers"].values()), ATT_OWNER, F.t(100))
        shutil.rmtree(d)
        shutil.copytree(mine, d)
        return d

    def test_every_writer_refuses_the_replaced_place(self):
        """The holder's routine commands, with the holder's own log key: checkpoint and sign without the option, with
        the holder's own log key named as the former key, and every other writer: exit 1, ROLE-7, nothing written.
        MUST: ROLE-7"""
        d = self.replaced()
        k = self.k
        for cmd in [("trigpoint-disc", "checkpoint", d, "--log-key", k["log.key"]),
                    ("trigpoint-disc", "sign", d, "--log-key", k["log.key"]),
                    ("trigpoint-disc", "checkpoint", d, "--log-key", k["log.key"], "--former-log-key", k["log.vkey"]),
                    ("trigpoint-disc", "sign", d, "--log-key", k["log.key"], "--former-log-key", k["log.key"]),
                    ("trigpoint-disc", "checkpoint", d, "--log-key", k["log.key"], "--former-log-key", k["new.vkey"])
                    ] + self.writers(d):
            with self.subTest(cmd=cmd[1:2] + cmd[3:4]):
                err = self.assertRefused(d, cmd, words=("ROLE-7", "nothing was signed or written"))
                if cmd[1] in ("checkpoint", "sign"):
                    self.assertIn("--former-log-key", err)
        self.assertFalse(any(n.startswith("pub-") for n in os.listdir(self.work)))
        self.assertEqual(result(d)[1], "fails")       # a change of log key not finished: the place fails as it stands

    def test_in_process_every_path_refuses(self):
        """Through the module, as through the commands: no path takes the replaced-key manifest without the former key,
        and the former key must be the one whose line the manifest carries.
        MUST: ROLE-7"""
        d = self.replaced()
        own = ed25519.public_key(F.LOG)
        calls = [lambda p: p.checkpoint(F.LOG), lambda p: p.sign(F.LOG),
                 lambda p: p.checkpoint(F.LOG, former_log_key=own), lambda p: p.sign(F.LOG, former_log_key=own),
                 lambda p: p.append("record", "step", {"n": 1}, F.t(10 ** 9)),
                 lambda p: p.append_many("record", [("step", {"n": 1}, F.t(10 ** 9))]),
                 lambda p: p.seal(F.HARNESS, F.BRAIN, F.t(10 ** 9)),
                 lambda p: p.propose("n13", b"x\n", "caps", F.t(10 ** 9)),
                 lambda p: p.change_caps({"hosts": 2}, F.OWNER, F.t(10 ** 9)),
                 lambda p: p.writable(),
                 lambda p: place.export_bytes(d, public=True, log_seed=F.LOG)]
        before = snapshot(d)
        for i, call in enumerate(calls):
            with self.subTest(i=i):
                with self.assertRaises(place.DiscError) as cm:
                    call(place.Place(d))
                self.assertNotIsInstance(cm.exception, place.NotUsable)
                self.assertIn("ROLE-7", str(cm.exception))
        self.assertEqual(snapshot(d), before)

    def test_the_open_item_a_holder_who_names_the_other_partys_key(self):
        """What section 16 says stays open: a holder who names as the former key the other party's key (taken from the
        place, say) has checkpoint and sign sign such a disc; with --owner it is diverged.
        MUST: ROLE-7, VER-2"""
        d = self.replaced()
        k = self.k
        for cmd in (("checkpoint", d, "--log-key", k["log.key"], "--former-log-key", k["attacker.vkey"]),
                    ("sign", d, "--log-key", k["log.key"], "--former-log-key", k["attacker.vkey"])):
            r = run_bin("trigpoint-disc", *cmd)
            self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(result(d, "--owner", OWNER_VKEY), (3, "diverged"))
        has(self, section16_item(_text(SPEC), "What the log key signs in a place others can write."),
            "A holder who names as the former key a file that is not its own former key (one taken from the place, or "
            "from whoever put the copy there) has those two commands sign such a disc")


class HonestKeyChange(KeyChangeCase):
    """The owner's change of log key: the first checkpoint and sign name the key it replaced."""

    def test_with_the_former_key_in_each_form(self):
        """The former key as its .vkey, as the key itself (a verifier key on the command line), and as its own key
        file: checkpoint and sign exit 0, and the place passes.
        MUST: ROLE-7, MSIG-2"""
        vkey = F._rb(self.k["log.vkey"]).decode().strip()
        for form in (self.k["log.vkey"], vkey, self.k["log.key"]):
            with self.subTest(form=form[-12:]):
                d = self.pending()
                for cmd in (("checkpoint", d, "--log-key", self.k["new.key"], "--former-log-key", form),
                            ("sign", d, "--log-key", self.k["new.key"], "--former-log-key", form)):
                    r = run_bin("trigpoint-disc", *cmd)
                    self.assertEqual(r.returncode, 0, (cmd[0], r.stderr))
                self.assertEqual(result(d, "--owner", OWNER_VKEY)[0], 0)

    def test_missing_option_refused(self):
        """Without --former-log-key, checkpoint and sign refuse, exit 1, ROLE-7, saying to give it; nothing written.
        And sign still needs it after checkpoint: the manifest is still the former key's.
        MUST: ROLE-7"""
        d = self.pending()
        k = self.k
        for cmd in (("checkpoint", d, "--log-key", k["new.key"]), ("sign", d, "--log-key", k["new.key"])):
            err = self.assertRefused(d, ("trigpoint-disc",) + cmd, words=("ROLE-7", "give --former-log-key",
                                                                         "nothing was signed or written"))
            self.assertNotIn("Traceback", err)
        r = run_bin("trigpoint-disc", "checkpoint", d, "--log-key", k["new.key"], "--former-log-key", k["log.vkey"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRefused(d, ("trigpoint-disc", "sign", d, "--log-key", k["new.key"]),
                           words=("ROLE-7", "--former-log-key"))
        r = run_bin("trigpoint-disc", "sign", d, "--log-key", k["new.key"], "--former-log-key", k["log.vkey"])
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_wrong_former_key_refused(self):
        """A former key that is not the one whose line the manifest carries (the new key, another party's, the owner
        key): exit 1, ROLE-7, nothing written.
        MUST: ROLE-7"""
        d = self.pending()
        k = self.k
        for wrong in (k["new.vkey"], k["attacker.vkey"], k["attacker.key"], OWNER_VKEY):
            for c in ("checkpoint", "sign"):
                with self.subTest(wrong=wrong[-14:], c=c):
                    self.assertRefused(d, ("trigpoint-disc", c, d, "--log-key", k["new.key"], "--former-log-key",
                                           wrong), words=("ROLE-7", "--former-log-key names"))

    def test_a_former_key_that_is_no_log_key(self):
        """A file that holds no Ed25519 key, an es256 key, a witness's key, or the option twice: exit 2, nothing
        written.
        MUST: ROLE-7"""
        d = self.pending()
        k = self.k
        F._wt(self.j("junk"), "not a key\n")
        r = run_bin("trigpoint-witness", "keygen", "n13.witness.invalid", self.j("w.key"))   # type 0x04
        self.assertEqual(r.returncode, 0, r.stderr)
        es = "es256:" + note.b64encode(b"\x04" + bytes(range(64)))
        for bad in ([self.j("junk")], [es], [self.j("w.key")], [self.j("missing")],
                    [k["log.vkey"], "--former-log-key", k["log.vkey"]]):
            with self.subTest(bad=bad[0][-10:]):
                self.assertRefused(d, ("trigpoint-disc", "checkpoint", d, "--log-key", k["new.key"],
                                       "--former-log-key") + tuple(bad), code=2, words=("--former-log-key",))

    def test_every_other_writer_refused_until_the_change_is_finished(self):
        """In the middle of the change, every writer but checkpoint and sign refuses, exit 1, ROLE-7, pointing to the
        steps that finish it; nothing written. After them, they run again.
        MUST: ROLE-7"""
        d = self.pending()
        for cmd in self.writers(d):
            with self.subTest(cmd=cmd[1]):
                err = self.assertRefused(d, cmd, words=("ROLE-7", "--former-log-key", "nothing was signed or written"))
                self.assertIn("no command but checkpoint and sign runs here", err)
        k = self.k
        for c in ("checkpoint", "sign"):
            r = run_bin("trigpoint-disc", c, d, "--log-key", k["new.key"], "--former-log-key", k["log.vkey"])
            self.assertEqual(r.returncode, 0, r.stderr)
        for cmd in (("append", d, "--log", "record", "--type", "step", "--data", '{"n":1}'),
                    ("caps", d, "--file", self.j("caps.json"), "--owner-key", k["owner.key"]),
                    ("checkpoint", d, "--log-key", k["new.key"]), ("sign", d, "--log-key", k["new.key"])):
            r = run_bin("trigpoint-disc", *cmd)
            self.assertEqual(r.returncode, 0, (cmd[0], r.stderr))
        self.assertEqual(result(d, "--owner", OWNER_VKEY)[0], 0)

    def test_after_the_new_key_signs_the_option_is_refused(self):
        """Once the new key has signed a manifest there is no change to finish: --former-log-key, even the right one,
        is an argument the command cannot use (exit 2), and nothing is written; without it the commands run. On a
        place that never changed its log key, the same.
        MUST: ROLE-7"""
        d = self.pending()
        k = self.k
        for c in ("checkpoint", "sign"):
            self.assertEqual(run_bin("trigpoint-disc", c, d, "--log-key", k["new.key"], "--former-log-key",
                                     k["log.vkey"]).returncode, 0)
        r = run_bin("trigpoint-disc", "append", d, "--log", "record", "--type", "step", "--data", '{"n":2}')
        self.assertEqual(r.returncode, 0, r.stderr)
        for c in ("checkpoint", "sign"):
            with self.subTest(c=c):
                err = self.assertRefused(d, ("trigpoint-disc", c, d, "--log-key", k["new.key"], "--former-log-key",
                                             k["log.vkey"]), code=2, words=("--former-log-key is not used here",
                                                                            "ROLE-7"))
                self.assertIn("nothing was signed or written", err)
        for c in ("checkpoint", "sign"):
            self.assertEqual(run_bin("trigpoint-disc", c, d, "--log-key", k["new.key"]).returncode, 0)
        self.assertEqual(result(d, "--owner", OWNER_VKEY)[0], 0)
        plain = self.copy()
        self.assertRefused(plain, ("trigpoint-disc", "checkpoint", plain, "--log-key", k["log.key"],
                                   "--former-log-key", k["log.vkey"]), code=2, words=("ROLE-7",))
        # in process: NotUsable
        with self.assertRaises(place.NotUsable):
            place.Place(plain).sign(F.LOG, former_log_key=ed25519.public_key(F.LOG))

    def test_in_process_change(self):
        """The module's own route: change_roles, then checkpoint and sign with former_log_key; nothing else takes the
        replaced-key manifest.
        MUST: ROLE-7"""
        d = self.copy()
        p = place.Place(d)
        cur = p.roles_in_force()
        p.change_roles(R.Key("ed25519", ed25519.public_key(NEW)), list(cur["owners"].values()),
                       list(cur["approvers"].values()), F.OWNER, F.t(10 ** 9))
        with self.assertRaises(place.DiscError):
            place.Place(d).checkpoint(NEW)
        with self.assertRaises(place.DiscError):
            place.Place(d).checkpoint(NEW, former_log_key=ed25519.public_key(NEW))
        place.Place(d).checkpoint(NEW, former_log_key=ed25519.public_key(F.LOG))
        place.Place(d).sign(NEW, former_log_key=ed25519.public_key(F.LOG))
        place.Place(d).append("record", "step", {"n": 1}, F.t(10 ** 9 + 1))
        place.Place(d).checkpoint(NEW)
        place.Place(d).sign(NEW)
        self.assertEqual(F.run_check(place.export_bytes(d)).failures, [])

    def test_honest_sequences_without_a_key_change_need_nothing_new(self):
        """Growth, checkpoint and sign on a place whose log key never changed: no option, exit 0 each, and it passes.
        MUST: ROLE-7"""
        d = self.copy()
        k = self.k
        for cmd in (("append", d, "--log", "record", "--type", "step", "--data", '{"n":1}'),
                    ("checkpoint", d, "--log-key", k["log.key"]), ("sign", d, "--log-key", k["log.key"]),
                    ("append", d, "--log", "record", "--type", "step", "--data", '{"n":2}'),
                    ("caps", d, "--file", self.j("caps.json"), "--owner-key", k["owner.key"]),
                    ("checkpoint", d, "--log-key", k["log.key"]), ("sign", d, "--log-key", k["log.key"])):
            r = run_bin("trigpoint-disc", *cmd)
            self.assertEqual(r.returncode, 0, (cmd[0], r.stderr))
        self.assertEqual(result(d, "--owner", OWNER_VKEY)[0], 0)


class TheText(unittest.TestCase):
    """ROLE-7 states the writer's MUST; section 16 no longer lists the whole-place replacement as open and says what
    remains; the README's key-change block runs the option, and its exit table says so."""

    @classmethod
    def setUpClass(cls):
        cls.spec, cls.readme = _text(SPEC), _text(README)

    def test_role_7(self):
        """MUST: ROLE-7"""
        t = req(self.spec, "ROLE-7")
        for want in ("a writer MUST NOT take that manifest as the state it has checked unless the key's holder names "
                     "the log key the change replaced, from its own records and not from the place, and the key of (1) "
                     "is that key",
                     "In that state it MUST run only the two commands that finish the change",
                     "MUST refuse every other command that signs with the log key or writes a row",
                     "a writer given a former key then MUST refuse it as an argument it cannot use",
                     "`trigpoint-disc checkpoint` and `sign` take the former key as `--former-log-key`"):
            has(self, t, want)

    def test_section_16(self):
        """MUST: ROLE-7"""
        t = section16_item(self.spec, "What the log key signs in a place others can write.")
        hasnt(self, t, "And it can put in the place a disc of its own making")
        hasnt(self, t, "the holder's `checkpoint` and `sign` sign it.")
        for want in ("It cannot have the holder's commands sign a disc of its own making put in the place",
                     "What remains open here is four things.",
                     "A holder who names as the former key a file that is not its own former key",
                     "The rollback above, to an earlier signed state put back whole, stays open.",
                     "And so do the rows above a log's last signed rows, above, which the holder's next `checkpoint` "
                     "and `sign` sign."):
            has(self, t, want)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "gen_limits.py"), "--check"],
                           capture_output=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_readme(self):
        """MUST: ROLE-7"""
        block = self.readme[self.readme.index("### When the owner changes the log key"):]
        block = block[:block.index("\n## ")]
        for want in ("trigpoint-disc checkpoint mine --log-key keys/newlog.key --former-log-key keys/log.key",
                     "trigpoint-disc sign mine --log-key keys/newlog.key --former-log-key keys/log.key",
                     "`--former-log-key` is refused as an argument the command cannot use (exit 2)",
                     "Without the option, `checkpoint` and `sign` refuse (exit 1, ROLE-7, saying to give it)"):
            has(self, block, want)
        self.assertIn("exit 1\nwitness/growth/0.note", block)
        self.assertIn("signed mine/manifest.json\n...\nexit 2\n", block)
        rows = [ln for ln in self.readme.splitlines() if ln.startswith("| `trigpoint-disc checkpoint`, `sign`")]
        self.assertEqual(len(rows), 1)
        has(self, rows[0], "no `--former-log-key`, or one that is not the key whose line the place's manifest carries")
        has(self, rows[0], "given when no change of log key is waiting to be finished")
        rows = [ln for ln in self.readme.splitlines() if ln.startswith("| `trigpoint-disc append`")]
        has(self, rows[0], "until that key has signed a manifest (ROLE-7: finish the change with `checkpoint` and "
                           "`sign` first)")

    def test_cli_help(self):
        """MUST: ROLE-7"""
        for c in ("checkpoint", "sign"):
            r = run_bin("trigpoint-disc", c, "--help")
            self.assertEqual(r.returncode, 0)
            self.assertIn(b"--former-log-key", r.stdout)


if __name__ == "__main__":
    unittest.main()
