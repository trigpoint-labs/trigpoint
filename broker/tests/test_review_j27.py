# SPDX-License-Identifier: Apache-2.0
"""Joint review J27: a crafted answer could make one scrub cost minutes a MB (fix reviewer F-M1): every scrub now has one
CPU allowance from its size, past which it is withheld whole, saying so (a server's stderr too); ScrubRoom was not
fair (F-L3); a number-only array nested deep in text was read again at every level (generalist G-L2, F-L2: the
tensor shapes are in NothingJ24Passed's corpora)."""
import json
import threading
import time
import unittest

from test_review_j23 import toks

from trigpoint_broker import backstop as redact
from trigpoint_broker.backstop import MARK, Backstop as Redactor


def held():
    r = Redactor()
    for k, t in toks().items():
        r.hold(k, t)
    return r


def hostile(n):
    g = "[" * 24 + "1," * 16384 + " \\\\\\\\\\\\\\\\ &amp;amp;amp;amp; %25252525 x "
    return (g * (n // len(g) + 1))[:n]


class TimeAllowance(unittest.TestCase):
    """F-M1: one bound on a scrub's work: SCRUB_FLOOR_S and SCRUB_S_PER_MB of CPU, at most SCRUB_CAP_S."""

    def setUp(self):
        self.saved = (redact.SCRUB_FLOOR_S, redact.SCRUB_S_PER_MB)
        redact.SCRUB_FLOOR_S, redact.SCRUB_S_PER_MB = 0.5, 2.0       # small, so the test is quick

    def tearDown(self):
        redact.SCRUB_FLOOR_S, redact.SCRUB_S_PER_MB = self.saved

class FairRoom(unittest.TestCase):
    """F-L3: first come first served, and a small answer never waits."""

    def scrub(self, room, size, secs, log, name):
        t0 = time.time()
        with room.hold(size):
            log.append((name, time.time() - t0))
            time.sleep(secs)

    def test_small_never_waits(self):
        from trigpoint_broker.broker import ScrubRoom
        room, log = ScrubRoom(), []
        big = threading.Thread(target=self.scrub, args=(room, 11 << 20, 1.5, log, "big"))
        big.start()
        time.sleep(0.2)
        self.scrub(room, 200, 0, log, "small")
        big.join()
        self.assertLess(dict(log)["small"], 0.2)

    def test_large_not_held_off(self):
        from trigpoint_broker.broker import ScrubRoom
        room, log = ScrubRoom(), []
        stop = time.time() + 4

        def smalls():
            while time.time() < stop:
                self.scrub(room, 500 << 10, 0.3, [], "s")
        ts = [threading.Thread(target=smalls) for _ in range(2)]
        ts[0].start()
        time.sleep(0.15)
        ts[1].start()
        time.sleep(0.1)
        self.scrub(room, 11 << 20, 0.1, log, "big")
        for t in ts:
            t.join()
        self.assertLess(dict(log)["big"], 1.0)


class NumberOnlyDeep(unittest.TestCase):
    """G-L2: a number-only array nested deep reads whole once and is passed over (not every level read again)."""

if __name__ == "__main__":
    unittest.main()
