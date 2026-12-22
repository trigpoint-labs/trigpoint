# SPDX-License-Identifier: Apache-2.0
"""The phone flow through the real relay Worker (wrangler dev, or a deployed one). Skipped unless
TRIGPOINT_RELAY_URL is set, e.g. http://127.0.0.1:8799/relay."""
import os
import unittest

import test_phone
from kit import ORIGIN

from trigpoint_daemon.core import Daemon
from trigpoint_daemon.relay_http import HttpRelay

URL = os.environ.get("TRIGPOINT_RELAY_URL")


@unittest.skipUnless(URL, "no relay URL")
class ThroughTheWorker(test_phone.Phone):
    def setUp(self):
        super().setUp()
        self.D._stop = True
        self.D = Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state2"), origin=ORIGIN,
                        relay=HttpRelay(URL))
        self.addCleanup(setattr, self.D, "_stop", True)

    def test_4_9_12_14_through_the_relay(self):
        # the Worker stores envelopes where this test can't read them: pass line 4 is the Worker's own test
        self.D.relay.raw_bytes = lambda mbox: b'"ct"'
        super().test_4_9_12_14_through_the_relay()


if __name__ == "__main__":
    unittest.main()
