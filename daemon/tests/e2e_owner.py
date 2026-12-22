# SPDX-License-Identifier: Apache-2.0
"""The e2e test's other parties: the owner (who holds the owner key, on another machine) and the agent (who
proposes). Usage:
  e2e_owner.py prep DIR                       a new disc; prints {place, log_key, owner_key, keys}
  e2e_owner.py add-pending STATE OWNER_KEY    approve every passkey waiting for the owner key
  e2e_owner.py propose PLACE ID TEXT          the agent proposes a change to MAP.md
  e2e_owner.py egress-refuse STATE N HOST...  the egress proxy asks about HOST N times each (refused: unlisted)
"""
import glob
import json
import os
import subprocess
import sys

import kit
from kit import tool
from trigpoint_daemon import cli
from trigpoint_disc import fmt, note, place
from trigpoint_disc import roles as R


def main(a):
    if a[0] == "prep":
        d = a[1]
        keys = os.path.join(d, "owner-machine")
        rc, out, err = tool("trigpoint-disc", "keygen", keys, "--disc", kit.NAME)
        assert rc == 0, err
        with open(os.path.join(keys, "log.key")) as f:
            seed = note.Signer.from_skey(f.read().strip()).seed
        pl = os.path.join(d, "place")
        place.Place.create(pl, kit.NAME, R.LocalKey.from_file(os.path.join(keys, "owner.key")), seed,
                           {"MAP.md": b"# Map\n\nWhere the agent goes.\n"}, kit.CAPS, kit.REFLECTION,
                           {"name": "harness", "sha256": fmt.digest(b"h")},
                           {"name": "brain", "sha256": fmt.digest(b"b")}, fmt.now())
        P = place.Place(pl)
        P.propose("p1", b"Add: check the model retirement pages every week.\n", "paper:MAP.md", fmt.now())
        P.propose("p2", b"Add: quote pages with no date as if they were fresh.\n", "paper:MAP.md", fmt.now())
        P.checkpoint(seed)
        P.sign(seed)
        print(json.dumps({"place": pl, "log_key": os.path.join(keys, "log.key"),
                          "owner_key": os.path.join(keys, "owner.key"), "keys": keys}))
    elif a[0] == "add-pending":
        state, owner_key = a[1], a[2]
        v = cli._call(state, "GET", "approvers")
        for p in v["pending"]:
            dec = cli._call(state, "GET", "approvers/%s/decision" % p["id"])
            f = os.path.join(os.path.dirname(owner_key), "roles-%s.json" % p["id"])
            out = f + ".approval"
            for x in (f, out):
                if os.path.exists(x):
                    os.remove(x)
            with open(f, "w") as fh:
                json.dump(dec, fh)
            rc, so, se = tool("trigpoint-disc", "approve", f, "--key", owner_key, "--out", out)
            assert rc == 0, se
            with open(out) as fh:
                given = json.load(fh)
            cli._call(state, "POST", "approvers/owner-approval", given)
            print("added", p["label"])
    elif a[0] == "egress-refuse":
        from trigpoint_daemon import egress as E
        state, n = a[1], int(a[2])
        with open(os.path.join(state, "agent_port")) as f:
            link = E.Link(int(f.read().strip()), E.read_token(os.path.join(state, "egress.token")))
        for h in a[3:]:
            for _ in range(n):
                v = link.post("egress/open", {"cid": os.urandom(8).hex(), "host": h, "port": 443, "kind": "tls",
                                              "boot": "e2e00000"})
                assert v["verdict"] == "refused", v
        print("refused", " ".join(a[3:]))
    elif a[0] == "propose":
        P = place.Place(a[1])
        P.propose(a[2], a[3].encode() + b"\n", "paper:MAP.md", fmt.now())
        print("proposed", a[2])


if __name__ == "__main__":
    main(sys.argv[1:])
