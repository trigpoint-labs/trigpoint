# SPDX-License-Identifier: Apache-2.0
"""Telling a private key file from anything else, by its first characters alone, with nothing else imported: the
commands that only talk to the daemon (the agent's propose, the hook, the runner) need no disc library (round 8
stranger M1)."""


def is_key_file(path):
    """True if the file is a private key in either of the disc's forms (PRIVATE+KEY+... or -----BEGIN ...), judged
    from its first 12 characters after any leading whitespace, whitespace as the disc's own loader strips it (Python's
    str.strip: \\x1c to \\x1f and Unicode spaces too), read one byte at a time, so nothing past them is read
    (round 3 L1, round 4 L3)."""
    import codecs
    try:
        dec = codecs.getincrementaldecoder("utf-8")("replace")
        head = ""
        import os
        import stat
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            return False                                 # a pipe or a device: never waited on (round 21 deploy L1)
        with os.fdopen(fd, "rb", buffering=0) as f:      # unbuffered: one byte a read (round 5 H2)
            for _ in range(4096 + 64):
                b = f.read(1)
                if not b:
                    break
                for ch in dec.decode(b):
                    if head or not ch.isspace():
                        head += ch
                if len(head) >= 12:
                    break
        return head[:12] == "PRIVATE+KEY+" or head.startswith("-----BEGIN ")
    except OSError:
        return False
