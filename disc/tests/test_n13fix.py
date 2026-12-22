# SPDX-License-Identifier: Apache-2.0
"""Review round 13 of rc20: one test or more per medium of the three reports (review/n13)."""
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import container, ed25519, fmt, jcs, note, place
from trigpoint_disc import roles as R

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


EX = _load("make_example_agent_n13", "tools/make_example_agent.py")


def _tool(name, *args):
    p = subprocess.run([sys.executable, os.path.join(BIN, name)] + list(args), capture_output=True)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def _flat(t):
    return " ".join(t.split())


class N13(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="n13-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def _agent(self):
        path = os.path.join(self.d, "place")
        EX.build_place(path, self.d)
        return path

    # red team M2: approve signs only a decision in the form of APR-10, with no place given
    def test_approve_refuses_out_of_form_decisions(self):
        import json
        d = self.d
        self.assertEqual(_tool("trigpoint-disc", "keygen", os.path.join(d, "keys"), "--disc", "x1")[0], 0)
        key = os.path.join(d, "keys", "owner.key")
        with open(os.path.join(d, "keys", "log.key")) as fh:
            log_seed = note.Signer.from_skey(fh.read()).seed
        place.Place.create(os.path.join(d, "p"), "x1", R.LocalKey.from_file(key), log_seed,
                           {"a.md": b"a\n"}, {"x": 1},
                           {"trigger": {"rows": 1}, "min_gap_s": 0, "max_gap_s": 0, "budget": {"n": 1},
                            "lands_in": "growth"},
                           {"name": "h", "sha256": fmt.digest(b"h")}, {"name": "b", "sha256": fmt.digest(b"b")},
                           fmt.now())
        with open(os.path.join(d, "caps.json"), "w") as fh:
            fh.write('{"x": 2}')
        rc, o, e = _tool("trigpoint-disc", "decision", "caps", os.path.join(d, "p"), "--file",
                         os.path.join(d, "caps.json"), "--out", os.path.join(d, "dec.json"))
        self.assertEqual(rc, 0, e)
        with open(os.path.join(d, "dec.json")) as fh:
            base = json.load(fh)
        self.assertEqual(R.form_problems(base["decision"]), [])
        z = "sha256:" + "0" * 64
        cases = [dict(v=2), dict(lock_row=z), dict(growth_row=z), dict(reason="r", line="l"),
                 dict(action="decline", item="proposal:p", lock_row=z),
                 dict(action="decline", item="proposal:p", lock_row=z, reason="", line=""),
                 dict(action="decline", reason="r", line=""), dict(item="other"), dict(action="lift")]
        for i, mut in enumerate(cases):
            o_ = json.loads(json.dumps(base))
            o_.pop("h")
            o_.pop("challenge")
            o_["decision"].update(mut)
            f = os.path.join(d, "t%d.json" % i)
            with open(f, "w") as fh:
                json.dump(o_, fh)
            out = os.path.join(d, "t%d.out" % i)
            rc, so, se = _tool("trigpoint-disc", "approve", f, "--key", key, "--out", out)
            self.assertEqual(rc, 1, (mut, so, se))
            self.assertFalse(os.path.exists(out))
            self.assertIn("nothing was signed", se)
        # the decision as printed still signs
        rc, so, se = _tool("trigpoint-disc", "approve", os.path.join(d, "dec.json"), "--key", key, "--out",
                           os.path.join(d, "ok.out"))
        self.assertEqual(rc, 0, se)

    # red team M3: checkpoint and sign refuse a planted note with a line under the log key's name
    def test_checkpoint_and_sign_refuse_a_planted_line(self):
        path = self._agent()
        P = place.Place(path)
        for i in range(3):
            P.append("record", "step", {"i": i})
        P.checkpoint(EX.LOG)
        P.sign(EX.LOG)
        with open(os.path.join(path, "manifest.json"), "rb") as fh:
            m = jcs.loads(fh.read())
        origin = fmt.origin(m["disc"], "record")
        pub = note.b64decode(m["keys"]["log"])
        kid = note.key_id(origin, note.ALG_ED25519, pub)
        with open(os.path.join(path, "logs", "record.jsonl"), "rb") as fh:
            n = len(fh.read().split(b"\n")) - 1
        P = place.Place(path)
        P.append("record", "step", {"i": 9})
        size = n + 1
        text = note.format_checkpoint(origin, size, b"\x07" * 32)
        planted = text + b"\n" + note.SIG_PREFIX + origin.encode() + b" " + \
            note.b64encode(kid + b"\x00" * 64).encode() + b"\n"
        with open(os.path.join(path, "witness", "record", "%d.note" % size), "wb") as fh:
            fh.write(planted)
        P = place.Place(path)
        with self.assertRaises(place.DiscError) as e:
            P.checkpoint(EX.LOG)
        self.assertIn("line under the log key's name", str(e.exception))
        with self.assertRaises(place.DiscError):
            place.Place(path).sign(EX.LOG)
        # the same, with the true checkpoint text and a fake line: still refused
        good = note.format_checkpoint(origin, size, place.Place(path)._tree("record").root(size))
        with open(os.path.join(path, "witness", "record", "%d.note" % size), "wb") as fh:
            fh.write(good + b"\n" + note.SIG_PREFIX + origin.encode() + b" " +
                     note.b64encode(kid + b"\x00" * 64).encode() + b"\n")
        with self.assertRaises(place.DiscError) as e:
            place.Place(path).checkpoint(EX.LOG)
        self.assertIn("not the log key's signature", str(e.exception))

    # red team M1: a roles statement naming a growth row, with no growth log, fails ROLE-8, and trust refuses it
    def test_role8_without_a_growth_log(self):
        path = self._agent()
        P = place.Place(path)
        mine = R.Key("ed25519", ed25519.public_key(EX.OWNER))
        logk = R.Key("ed25519", ed25519.public_key(EX.LOG))
        P.change_roles(logk, [mine], [mine], EX.OWNER, EX.t(5000))
        P.checkpoint(EX.LOG)
        P.sign(EX.LOG)
        ents = [(e.name, e.data) for e in container.read(place.export_bytes(path))]
        m = jcs.loads(ents[0][1])
        mem = {k: v for k, v in ents[2:] if not k.startswith(("logs/growth", "witness/growth", "growth/"))}
        del m["parts"]["witness"]["logs"]["growth"]
        m["growth"]["proposals"] = {}
        m["members"] = [{"path": p, "sha256": fmt.digest(mem[p]), "size": len(mem[p])}
                        for p in sorted(mem, key=lambda x: x.encode())]
        mb = jcs.dumps(m)
        sig = note.sign_note(fmt.manifest_sig_text(m["disc"], mb),
                             [note.Signer(fmt.manifest_key_name(m["disc"]), EX.LOG)])
        data = container.write([("manifest.json", mb), ("manifest.sig", sig)] +
                               [(e["path"], mem[e["path"]]) for e in m["members"]], fmt.time_seconds(m["as_of"]))
        disc, rep = checker.read_export(data)
        rep = checker.check(disc, rep)
        self.assertIn("ROLE-8", {f.must for f in rep.failures})
        f = os.path.join(self.d, "nogrowth.disc")
        with open(f, "wb") as fh:
            fh.write(data)
        ws = os.path.join(self.d, "ws")
        self.assertEqual(_tool("trigpoint-witness", "init", ws)[0], 0)
        rc, out, err = _tool("trigpoint-witness", "trust", ws, "--disc", f)
        self.assertEqual(rc, 1, (out, err))

    # reader M1: one key in both lists has one registration
    def test_one_key_in_both_lists_has_one_entry(self):
        pub = b"\x04" + bytes.fromhex(
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
        a = R.Key("webauthn-es256", pub, credential_id=b"c1", rp_id="example.invalid",
                  origin="https://example.invalid")
        b = R.Key("webauthn-es256", pub, credential_id=b"c1", rp_id="other.invalid", origin="https://other.invalid")
        logk = R.Key("ed25519", ed25519.public_key(EX.LOG))
        d = {"disc": "x", "profile": fmt.PROFILE_AGENT, "seq": 0, "genesis_nonce": "0" * 32, "log": logk.entry(),
             "owners": [a.entry()], "approvers": [b.entry()]}
        _, problems = R.read_roles(d, statement_only=True)
        self.assertTrue(any(r == "ROLE-4" and "two different entries" in w for r, w in problems), problems)
        d["approvers"] = [a.entry()]
        _, problems = R.read_roles(d, statement_only=True)
        self.assertEqual(problems, [])

    # reader M2: section 16 names what ROLE-7 (3) and (5) leave open
    def test_section_16_names_what_stays_open(self):
        for name in ("SPEC.md", "README.md"):
            with open(os.path.join(ROOT, name), encoding="utf-8") as fh:
                t = _flat(fh.read())
            self.assertIn("What remains open here is four things.", t)
            self.assertNotIn("What remains open here is three things.", t)
            self.assertIn("take cosignature lines off a checkpoint the manifest lists", t)
            self.assertIn("whose approval ROLE-7 (5) does not judge", t)


if __name__ == "__main__":
    unittest.main()
