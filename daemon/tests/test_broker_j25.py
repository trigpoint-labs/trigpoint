# SPDX-License-Identifier: Apache-2.0
"""Joint review J25, the daemon's side: the broker's refusal for holding as many unsettled calls as it keeps notes of
has its own reason, `full`, with a true line that passes (fix reviewer F-L3); never `busy`, which says the daemon was
busy with large calls."""
import unittest

import test_approvals as TA
from test_broker_j3 import TOOLS

from trigpoint_daemon import tools as T


class Full(TA.Base):
    caps_extra = {"tools": TOOLS}
    run_start = TA.Tools.run_start

    def test_full_is_its_own_reason(self):
        self.run_start()
        v = self.D.tool_call("github", "create_issue", ["github:acme/site"], refuse="full", caller="broker")
        self.assertEqual(v["verdict"], "refused")
        self.assertNotIn("busy with other large calls", v["line"])
        self.assertIn("keeps notes of", v["line"])
        self.k.flush()
        row = self.calls()[-1]
        self.assertEqual((row["verdict"], row["why"], row["broker"]), ("refused", "broker", "full"))
        self.assertIn("full", T.BROKER_PASSING)                       # it passes: make the call again in a moment


if __name__ == "__main__":
    unittest.main()
