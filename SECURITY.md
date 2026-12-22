# Reporting a security problem

Please report it privately first: e-mail **security@trigpoint.xyz**, or use this repository's private security
advisory form ("Report a vulnerability" under the Security tab). Don't open a public issue for it.

Say which part (disc, daemon, door, broker or the allowlist), which commit of this repository you ran (`git rev-parse HEAD` in your
clone, or the release file's name), what you did, what you expected and what happened. Send a disc only as a public
export, or describe it; never send a key file (`*.key`) or a token. We will agree a disclosure date with you before
anything is published.

What counts:

- **disc:** a disc that passes `trigpoint-verify` when it should not (damaged, stripped, changed by someone who does
  not hold its keys, or contradicting a checkpoint you pinned), or a witness made to cosign a log that does not extend
  the checkpoint it holds. A disc rewritten by the holder of its keys that passes as `unanchored` or
  `consistent-unwitnessed` is expected; so are the other cases disc/README.md lists under "What this does NOT show".
- **daemon (preview):** an agent's user that lifts a pause, changes the limits or the tool list, or gets a call past
  the gate, without an approver's signature; a lift or approval the record shows that no approver made.
- **door (preview), the part of the daemon that holds the model key:** the agent's user that reads the model key,
  or a model call that goes through the door without the daemon judging it or without a row on the record.
- **broker (preview):** a service's login that reaches a tool server or the agent; a tool call that runs without the
  daemon judging it; the agent's user that reads the broker's store or uses its forwarder.
- **allowlist and its egress proxy (preview):** the agent's user that reaches a host or port the owner didn't sign,
  or gets past the wall around the proxy; bytes sent to a host before the daemon judged the connection, or a
  connection with no row on the record; a signature that adds to the list something other than what the owner was
  shown (on the local page or by the command line).

Known limits are in [KNOWN_LIMITS.md](KNOWN_LIMITS.md). A way around one of them that the file does not describe is
worth reporting too.
