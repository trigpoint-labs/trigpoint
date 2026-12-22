#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""A stand-in for `systemctl show UNIT -p PROP ...` in the tests of agent-verdict --unit (J16 item 2): it prints the
unit's state from TPD_FAKE_UNIT (JSON), or from the file TPD_FAKE_UNIT_FILE names, as systemd would. The main
process's start and exit are given as wall-clock times ("start", "end") and printed as systemd's monotonic microseconds.
Nothing else: it never runs anything."""
import json
import os
import sys
import time


def main(argv):
    raw = os.environ.get("TPD_FAKE_UNIT")
    if raw is None:
        with open(os.environ["TPD_FAKE_UNIT_FILE"]) as f:
            raw = f.read()
    st = {"ActiveState": "inactive", "Result": "success", "ExecMainCode": "1", "ExecMainStatus": "0"}
    st.update(json.loads(raw))
    wall, mono = time.time(), time.monotonic()
    for k in ("start", "end"):
        name = "ExecMainStartTimestampMonotonic" if k == "start" else "ExecMainExitTimestampMonotonic"
        v = st.pop(k, None)
        if v is not None and mono - (wall - float(v)) <= 0:
            # systemd never gives a time before the boot: a test asking for one is wrong, never a unit that
            # didn't run (12 Dec)
            sys.stderr.write("fake_systemctl: %s %.3f is before this machine booted\n" % (k, float(v)))
            return 3
        st[name] = "0" if v is None else str(int((mono - (wall - float(v))) * 1e6))
    props = [argv[i + 1] for i, a in enumerate(argv) if a == "-p"]
    if argv[:1] != ["show"] or not props:
        return 1
    for p in props:
        print(st.get(p, "") if "--value" in argv else "%s=%s" % (p, st.get(p, "")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
