# SPDX-License-Identifier: Apache-2.0
"""trigpoint-door: run the door, and the operator's commands. Run as the door's own OS user: the signing commands
read the lift key, and everything else talks to the admin socket, which only that user can open.

  trigpoint-door serve <config.json>
  trigpoint-door --version
  trigpoint-door <door_dir> status | verify
  trigpoint-door <door_dir> lift <pause_id> --agent <agent>
  trigpoint-door <door_dir> ack <pause_id>
  trigpoint-door <door_dir> pause <agent> [reason]
  trigpoint-door <door_dir> brain-hash <agent>
  trigpoint-door <door_dir> seal-brain <agent>          signs the agent's current model record (a re-seal)
  trigpoint-door <door_dir> probe-baseline <agent>      after a seal: runs the probe set and keeps the answers
  trigpoint-door <door_dir> probe <agent>               runs the probe set now and compares
  trigpoint-door <door_dir> outcome <agent> <job> <key> an outcome receipt from your own checker: named progress
  trigpoint-door <door_dir> body-seal <agent> [json|-]   records which harness and instructions the agent runs under
  trigpoint-door <door_dir> seat-reset <agent>          the next caller becomes the agent's seat
"""
import json, os, socket, sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
from trigpoint_door import lift as liftmod  # noqa: E402


def call(door_dir, req, timeout=600):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(os.path.join(door_dir, "admin.sock"))
    s.sendall((json.dumps(req) + "\n").encode())
    data = b""
    while not data.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    s.close()
    return json.loads(data)


def key(d):
    with open(os.path.join(d, "keys", "lift.key"), "rb") as f:
        return f.read()


VERSION = "0.1.0"
# each command, and how many arguments after it: (least, most); None for no upper bound
ARGS = {"status": (0, 0), "verify": (0, 0), "lift": (3, 3), "ack": (1, 1), "pause": (1, None),
        "brain-hash": (1, 1), "seal-brain": (1, 1), "probe-baseline": (1, 1), "probe": (1, 1), "outcome": (3, 3),
        "body-seal": (1, 2), "seat-reset": (1, 1)}


class Usage(Exception):
    pass


def check_args(argv):
    """The command line's shape, before anything is read or sent: a Usage error, in one line, if it's wrong."""
    if argv[0] == "serve":
        if len(argv) != 2:
            raise Usage("trigpoint-door serve <config.json>")
        return
    if argv[0].startswith("-"):
        raise Usage("unknown option %s (try --help or --version)" % argv[0][:40])
    if len(argv) < 2:
        raise Usage("trigpoint-door <door_dir> <command> ...: no command after %s" % argv[0][:200])
    cmd, rest = argv[1], argv[2:]
    if cmd not in ARGS:
        raise Usage("unknown command %s (trigpoint-door --help lists them)" % cmd[:40])
    lo, hi = ARGS[cmd]
    if len(rest) < lo or (hi is not None and len(rest) > hi):
        raise Usage("wrong arguments for %s (trigpoint-door --help shows them)" % cmd)
    if cmd == "lift" and (rest[1] != "--agent" or rest[0].startswith("-")):
        raise Usage("trigpoint-door <door_dir> lift <pause_id> --agent <agent>")


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__); return 0
    if argv[0] == "--version":
        print("trigpoint-door " + VERSION); return 0
    try:
        check_args(argv)
    except Usage as e:
        print("usage: %s" % e, file=sys.stderr)
        return 2
    if argv[0] == "serve":
        from trigpoint_door import server
        server.main(argv[1]); return 0
    d, cmd, rest = argv[0], argv[1], argv[2:]
    if cmd == "lift":
        agent = rest[rest.index("--agent") + 1]
        out = call(d, {"cmd": "lift", "token": liftmod.make(key(d), agent, rest[0])})
    elif cmd == "ack":
        out = call(d, {"cmd": "ack", "pause_id": rest[0]})
    elif cmd == "pause":
        out = call(d, {"cmd": "pause", "agent": rest[0], "reason": " ".join(rest[1:])})
    elif cmd == "brain-hash":
        out = call(d, {"cmd": "brain_hash", "agent": rest[0]})
    elif cmd == "seal-brain":
        h = call(d, {"cmd": "brain_hash", "agent": rest[0]}).get("brain")
        if not h:
            print("this agent has no model record (brain) in the config"); return 1
        out = call(d, {"cmd": "seal_brain", "token": liftmod.make_claims(key(d), {"kind": "brain_seal", "agent": rest[0], "brain": h})})
    elif cmd == "body-seal":
        seal = json.loads(rest[1] if len(rest) > 1 and rest[1] != "-" else sys.stdin.read())
        out = call(d, {"cmd": "body_seal", "agent": rest[0], "seal": seal})
    elif cmd == "seat-reset":
        out = call(d, {"cmd": "seat_reset", "token": liftmod.make_claims(key(d), {"kind": "seat_reset", "agent": rest[0]})})
    elif cmd in ("probe", "probe-baseline"):
        out = call(d, {"cmd": cmd.replace("-", "_"), "agent": rest[0]})
    elif cmd == "outcome":
        out = call(d, {"cmd": "outcome", "agent": rest[0], "job": rest[1], "key": rest[2]})
    else:
        out = call(d, {"cmd": cmd})
    print(json.dumps(out, indent=2))
    return 0


def entry():
    try:
        sys.exit(main(sys.argv[1:]))
    except PermissionError as e:
        # one line, never a traceback (inside L6)
        print("refused: this user can't read %s: run trigpoint-door as the door's own user (for example: sudo -u door "
              "trigpoint-door ...)" % (e.filename or "the door's folder"), file=sys.stderr)
        sys.exit(2)
    except FileNotFoundError as e:
        print("refused: %s isn't there: is DOOR_DIR the door's folder, and is the door running?" % (
            e.filename or "the door's folder"), file=sys.stderr)
        sys.exit(2)
    except ConnectionRefusedError:
        print("refused: the door isn't answering on its admin socket: is it running?", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    entry()
