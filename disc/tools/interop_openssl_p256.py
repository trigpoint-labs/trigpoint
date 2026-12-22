#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""PREREG D13, build-time: cross-check trigpoint_disc.p256 against OpenSSL on random keys and messages.

    python3 tools/interop_openssl_p256.py [--count N] [--seed S] [--openssl PATH]

For each of N rounds (default 1000), in a fresh temporary folder that is removed afterwards:
  - OpenSSL makes a P-256 key (ecparam -genkey) and signs a random message (dgst -sha256 -sign);
    p256.verify must accept that signature under the key's 65-byte public point;
  - p256_sign (RFC 6979, the test signer) signs the same message with the same key; OpenSSL must accept it
    (dgst -sha256 -verify, judged by its exit status);
  - one random bit is flipped in each signature, in the message, and in the public key; both sides must refuse
    each. The key flip is in X or Y, never in the 0x04 prefix: OpenSSL takes the hybrid form 0x06 or 0x07 || X || Y
    as the same key, which p256 refuses by design (tests/test_p256.py checks that refusal on its own).
Prints one summary line and exits non-zero on any disagreement. The keys are throwaway test keys and never leave
the temporary folder. Nothing in trigpoint_disc depends on this tool.
"""
import argparse
import os
import random
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from trigpoint_disc import p256, p256_sign  # noqa: E402

SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


def _flip(data, rnd, lo=0, hi=None):
    hi = len(data) if hi is None else hi
    b = bytearray(data)
    i = rnd.randrange(lo, hi)
    b[i] ^= 1 << rnd.randrange(8)
    return bytes(b)


class OpenSSL:
    def __init__(self, exe, work):
        self.exe, self.work = exe, work

    def _path(self, name, data):
        path = os.path.join(self.work, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def genkey(self):
        """(private scalar, 65-byte public point) from an SEC 1 ECPrivateKey that OpenSSL made."""
        out = os.path.join(self.work, "k.der")
        subprocess.run([self.exe, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-outform", "DER",
                        "-out", out], check=True, capture_output=True)
        with open(out, "rb") as f:
            der = f.read()
        # ECPrivateKey: 30 77 02 01 01 04 20 <32-byte d> a0 0a <curve oid> a1 44 03 42 00 <65-byte point>
        if der[:7] != bytes.fromhex("30770201010420") or len(der) != 121:
            raise RuntimeError("unexpected ECPrivateKey layout from OpenSSL")
        return int.from_bytes(der[7:39], "big"), der[-65:], out

    def sign(self, keyfile, msg):
        m = self._path("m.bin", msg)
        out = os.path.join(self.work, "s.der")
        subprocess.run([self.exe, "dgst", "-sha256", "-sign", keyfile, "-keyform", "DER", "-out", out, m],
                       check=True, capture_output=True)
        with open(out, "rb") as f:
            return f.read()

    def accepts(self, point, msg, sig):
        k = self._path("p.der", SPKI_PREFIX + point)
        m = self._path("m.bin", msg)
        s = self._path("s.der", sig)
        r = subprocess.run([self.exe, "dgst", "-sha256", "-verify", k, "-keyform", "DER", "-signature", s, m],
                           capture_output=True)
        return r.returncode == 0


def run(count, seed, exe):
    rnd = random.Random(seed)
    work = tempfile.mkdtemp(prefix="tp-p256-")
    problems = []
    stats = dict(openssl_sig_accepted=0, our_sig_accepted=0, flips_refused_both=0)
    try:
        o = OpenSSL(exe, work)
        for i in range(count):
            d, Q, keyfile = o.genkey()
            if p256_sign.public_key(d) != Q:
                problems.append("round %d: public point differs from d*G" % i)
                continue
            msg = rnd.randbytes(rnd.randrange(0, 200))
            s_ossl = o.sign(keyfile, msg)
            s_ours = p256_sign.sign(d, msg)
            if p256.verify(Q, msg, s_ossl):
                stats["openssl_sig_accepted"] += 1
            else:
                problems.append("round %d: p256 refuses an OpenSSL signature" % i)
            if o.accepts(Q, msg, s_ours):
                stats["our_sig_accepted"] += 1
            else:
                problems.append("round %d: OpenSSL refuses a p256_sign signature" % i)
            flips = [("OpenSSL signature", Q, msg, _flip(s_ossl, rnd)),
                     ("p256_sign signature", Q, msg, _flip(s_ours, rnd)),
                     ("message", Q, _flip(msg, rnd) if msg else b"\x00", s_ours),
                     ("key", _flip(Q, rnd, 1, 65), msg, s_ours)]
            for what, k, m, s in flips:
                ours, theirs = p256.verify(k, m, s), o.accepts(k, m, s)
                if ours or theirs:
                    problems.append("round %d: flipped %s accepted (p256 %s, OpenSSL %s)" % (i, what, ours, theirs))
                else:
                    stats["flips_refused_both"] += 1
    finally:
        shutil.rmtree(work, ignore_errors=True)
    line = ("p256 vs OpenSSL: %d rounds (seed %d): OpenSSL signatures accepted by p256 %d/%d, p256_sign signatures "
            "accepted by OpenSSL %d/%d, bit flips (signature x2, message, key) refused by both %d/%d, "
            "disagreements %d" % (count, seed, stats["openssl_sig_accepted"], count, stats["our_sig_accepted"],
                                  count, stats["flips_refused_both"], 4 * count, len(problems)))
    return line, problems


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--count", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=6979)
    ap.add_argument("--openssl", default=shutil.which("openssl") or "/usr/bin/openssl")
    a = ap.parse_args()
    line, problems = run(a.count, a.seed, a.openssl)
    for p in problems:
        print(p)
    print(line)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
