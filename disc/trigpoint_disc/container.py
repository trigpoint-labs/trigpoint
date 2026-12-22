# SPDX-License-Identifier: Apache-2.0
"""The export container (SPEC.md section 13.1): a strict, deterministic subset of POSIX ustar.

write(entries, mtime) builds the archive. read(data) splits an archive into entries without trusting it: every
header is kept so the checker can compare it with the header these rules would build. Nothing here touches the file
system: entries are only ever (name, bytes) pairs in memory.
"""

BLOCK = 512

__all__ = ["ContainerError", "Entry", "header", "write", "read"]


class ContainerError(ValueError):
    pass


# SPEC.md EXP-2: a header's size is 11 octal digits, so a member of an export is at most this many bytes
MAX_SIZE = 8 ** 11 - 1


def header(name, size, mtime):
    """The one header SPEC.md EXP-2 allows for a member."""
    raw = name.encode("utf-8")
    if len(raw) > 100:
        raise ContainerError("a member path is longer than 100 bytes")
    if not 0 <= size < 8 ** 11 or not 0 <= mtime < 8 ** 11:
        raise ContainerError("size or mtime does not fit the header")
    h = bytearray(BLOCK)
    h[0:len(raw)] = raw
    h[100:108] = b"0000644\0"
    h[108:116] = b"0000000\0"
    h[116:124] = b"0000000\0"
    h[124:136] = b"%011o\0" % size
    h[136:148] = b"%011o\0" % mtime
    h[148:156] = b" " * 8
    h[156:157] = b"0"
    h[257:263] = b"ustar\0"
    h[263:265] = b"00"
    h[329:337] = b"0000000\0"
    h[337:345] = b"0000000\0"
    h[148:156] = b"%06o\0 " % sum(h)
    return bytes(h)


def write(entries, mtime):
    """entries: (name, bytes) in the order they go in. Returns the archive bytes."""
    out = bytearray()
    for name, data in entries:
        out += header(name, len(data), mtime)
        out += data
        out += b"\0" * (-len(data) % BLOCK)
    out += b"\0" * (2 * BLOCK)
    return bytes(out)


class Entry:
    """One archive entry as found. name is the path the header gives (prefix joined, if any); typeflag one byte."""

    def __init__(self, name, typeflag, size, mtime, data, raw_header, padding_zero=True):
        self.name, self.typeflag, self.size, self.mtime = name, typeflag, size, mtime
        self.data, self.raw_header = data, raw_header
        self.padding_zero = padding_zero      # the bytes after the data, up to the next 512-byte block, are all zero

    @property
    def regular(self):
        return self.typeflag == b"0"


def _octal(field):
    s = field.rstrip(b"\0 ").lstrip(b" ")
    if not s or any(c not in b"01234567" for c in s):
        raise ContainerError("a header number is not octal")
    return int(s, 8)


def read(data):
    """Split an archive into entries. Raises ContainerError if it is not even readable as ustar; anything readable
    is returned for the checker to judge."""
    data = bytes(data)
    if len(data) % BLOCK:
        raise ContainerError("the file is not a whole number of 512-byte blocks")
    entries, off = [], 0
    while True:
        if off + BLOCK > len(data):
            raise ContainerError("the archive ends without its two zero blocks")
        h = data[off:off + BLOCK]
        if h == b"\0" * BLOCK:
            if data[off + BLOCK:off + 2 * BLOCK] != b"\0" * BLOCK:
                raise ContainerError("a zero block that is not followed by a second one")
            if off + 2 * BLOCK != len(data):
                raise ContainerError("bytes after the two zero blocks that end the archive")
            return entries
        if h[257:263] != b"ustar\0" or h[263:265] != b"00":
            raise ContainerError("an entry header is not ustar")
        chk = _octal(h[148:156])
        if chk != sum(h[:148]) + 8 * 32 + sum(h[156:]):
            raise ContainerError("an entry header's checksum does not match")
        name = h[0:100].split(b"\0", 1)[0]
        prefix = h[345:500].split(b"\0", 1)[0]
        if prefix:
            name = prefix + b"/" + name
        try:
            name = name.decode("utf-8")
        except UnicodeDecodeError:
            raise ContainerError("an entry name is not UTF-8") from None
        size = _octal(h[124:136])
        mtime = _octal(h[136:148])
        typeflag = h[156:157]
        start = off + BLOCK
        stored = size if typeflag in (b"0", b"\0", b"7") else 0
        end = start + stored
        if end > len(data):
            raise ContainerError("an entry runs past the end of the file")
        pad_end = end + (-stored % BLOCK)
        # every byte of the archive is a header, a member's bytes, padding or the two zero blocks: the padding is
        # kept for the checker to judge (EXP-2: zeros), so no unsigned byte rides in it
        entries.append(Entry(name, typeflag, size, mtime, data[start:end], h, not data[end:pad_end].strip(b"\0")))
        off = pad_end
