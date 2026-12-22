# SPDX-License-Identifier: Apache-2.0
"""Files the broker keeps: its user's alone (folders 0700, files 0600), written whole or not at all."""
import json
import os
import stat


class NotPrivate(Exception):
    """A folder or file the broker keeps secrets in can be reached by another user."""


def private_dir(path):
    """Make the folder if it isn't there (0700), and refuse one another user can reach."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise NotPrivate("%s isn't a folder" % path)
    if st.st_uid != os.geteuid():
        raise NotPrivate("%s isn't this user's own" % path)
    if st.st_mode & 0o077:
        os.chmod(path, 0o700)
    return path


def check_private_file(path):
    """A file only its owner (this user) can read or write: a link, another user's file, or one others can read is
    refused, never read."""
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise NotPrivate("%s isn't a plain file" % path)
    if st.st_uid != os.geteuid():
        raise NotPrivate("%s isn't this user's own" % path)
    if st.st_mode & 0o077:
        raise NotPrivate("%s can be read by other users (mode %o): make it 0600" % (path, stat.S_IMODE(st.st_mode)))
    return st


def read_private(path, limit=1 << 20):
    check_private_file(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        return f.read(limit)


def write_private(path, data, sync=True):
    """Write a file whole, 0600, through a temporary file in the same folder and a rename. sync False: not flushed to
    the disk first (it outlives the process, not the machine's power)."""
    if isinstance(data, str):
        data = data.encode()
    tmp = "%s.%s.tmp" % (path, os.urandom(4).hex())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            if sync:
                os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_json(path, obj, sync=True):
    write_private(path, json.dumps(obj, indent=1, sort_keys=True) + "\n", sync)


def read_json(path, default=None):
    try:
        return json.loads(read_private(path, 64 << 20))
    except FileNotFoundError:
        return default


def mtime(path):
    try:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        return None


def shown(text):
    """Text from a service or the agent as a terminal shows it: control characters made visible."""
    out = []
    for ch in str(text):
        if ch in "\n\t" or (ch.isprintable() and not 0xD800 <= ord(ch) <= 0xDFFF):
            out.append(ch)
        else:
            out.append("\\x%02x" % ord(ch) if ord(ch) < 256 else "\\u%04x" % ord(ch))
    return "".join(out)
