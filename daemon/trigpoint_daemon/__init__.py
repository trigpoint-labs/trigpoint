# SPDX-License-Identifier: Apache-2.0
"""The Trigpoint daemon: the lock and the witness around a disc."""
import os
import sys

# the disc's library: installed (pip install trigpoint-disc), or a checkout named by TRIGPOINT_DISC
_disc = os.environ.get("TRIGPOINT_DISC")
if _disc and _disc not in sys.path:
    sys.path.insert(0, _disc)

__version__ = "0.1.0"
