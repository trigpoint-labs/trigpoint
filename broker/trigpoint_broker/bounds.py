# SPDX-License-Identifier: Apache-2.0
"""What reading JSON may take, weighed before it is read: count_raw on the text (its values and nesting, linear, making
no value), weigh and weight on what was read (what the backstop's scrub of it may take). Text the broker reads is
UTF-8 (JSON-RPC and MCP are): a request or a server's line that isn't is refused before it is counted (J30 G-M1,
F-L3: UTF-16 text counted as bytes undercounted its values)."""
import itertools
import re

MAX_DEPTH = 64                  # levels an answer may nest to be passed on
READ_MAX_DEPTH = 10000          # levels a request or a server's line may nest to be read at all (J29 BX-M1)
# what the backstop's scrub of an answer may take, in memory: each character of its strings and keys, and each value
# (each string, key, number and container: a new container or string where anything changed)
SCRUB_BYTES_PER_CHAR = 4
SCRUB_BYTES_PER_VALUE = 200


def weigh(obj):
    """(characters, values): its strings' and keys' characters; its values (each string, key, number, container)."""
    chars, values, stack = 0, 0, [obj]
    while stack:
        x = stack.pop()
        values += 1
        if isinstance(x, str):
            chars += len(x)
        elif isinstance(x, dict):
            for k, v in x.items():
                if isinstance(k, str):
                    chars += len(k)
                    values += 1
                stack.append(v)
        elif isinstance(x, (list, tuple)):
            stack.extend(x)
    return chars, values


def weight(obj):
    """What a scrub of obj may take, in bytes."""
    chars, values = weigh(obj)
    return chars * SCRUB_BYTES_PER_CHAR + values * SCRUB_BYTES_PER_VALUE


def utf8(raw):
    """raw (bytes) as text, or None if it isn't UTF-8 (a BOM-less UTF-16 or UTF-32 body among them)."""
    try:
        return raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    except UnicodeDecodeError:
        return None


# a string once its escaped backslashes and escaped quotes are taken out (count_raw): no backtracking, so linear
_JSTR = re.compile(r'"[^"]*"')
_JSTR_B = re.compile(rb'"[^"]*"')
_NOT_BRK = re.compile(r"[^\[\]{}]")
_NOT_BRK_B = re.compile(rb"[^\[\]{}]")
_DEPTH_STEP = bytes.maketrans(b"[{]}", b"\x01\x01\xff\xff")
_DEEP_RUN = re.compile(r"(?:[\[{]\s*){65,}")
_DEEP_RUN_B = re.compile(rb"(?:[\[{]\s*){65,}")


def count_raw(raw, most_values, most_depth=MAX_DEPTH):
    """(values, depth) of JSON text raw (bytes or str) before it is read: its values as weigh counts them (each string,
    key, number and container), from its commas, colons and brackets outside its strings; depth its brackets' nesting.
    Linear, and makes no value: the one look the broker takes at every JSON it reads before reading it (J29 BX-M1).
    Past most_values the depth isn't counted (None); past most_depth it is most_depth + 1."""
    b = isinstance(raw, (bytes, bytearray))
    # Its escaped backslashes are taken out first (pairs, left to right: a run of them keeps only its odd one), then
    # its escaped quotes: every quote left is a string's own, so "a\\" is one string (outside review L1), and a
    # string is a quote, anything but a quote, a quote, matched in one pass however the text is made. The pattern
    # this replaced (a string with its escapes) tried each quote of an unclosed "\"\"\"... to the end: 16 KB of
    # them took seconds, holding the interpreter. Two copies of the text at most, never a piece of each string
    pair, esc, none = (b"\\\\", b'\\"', b"") if b else ("\\\\", '\\"', "")
    q = raw.replace(pair, none) if pair in raw else raw
    q = q.replace(esc, none) if esc in q else q
    # each string is a value: past most_values of them it is counted no further, so the strings are never cut out
    # one by one, which would make a piece of each (J29: 4 MB of "a","a",..)
    strings = q.count(b'"' if b else '"') // 2
    if strings > most_values:
        return strings, None
    s = (_JSTR_B if b else _JSTR).sub(b"0" if b else "0", q)
    del q
    # a container's values are its commas and one more, if it isn't empty; a key is a colon: so, with the one at the
    # top, one for each comma, colon and opening bracket, less one for each empty container
    if b:
        values = 1 + sum(s.count(c) for c in (b",", b":", b"[", b"{")) - s.count(b"[]") - s.count(b"{}")
    else:
        values = 1 + sum(s.count(c) for c in (",", ":", "[", "{")) - s.count("[]") - s.count("{}")
    if values > most_values:
        # past the bound the depth isn't counted, but brackets opened most_depth + 1 times in a row are seen
        for m in (_DEEP_RUN_B if b else _DEEP_RUN).finditer(s):
            run = m.group()
            if sum(run.count(c) for c in ((b"[", b"{") if b else ("[", "{"))) > most_depth:
                return values, most_depth + 1
        return values, None
    s = (_NOT_BRK_B if b else _NOT_BRK).sub(b"" if b else "", s)
    if not b:
        s = s.encode("ascii")
    if not s:
        return values, 0
    # each opening bracket +1, each closing one -1 (as signed bytes), summed in order: the deepest is the largest sum
    depth = max(itertools.accumulate(memoryview(s.translate(_DEPTH_STEP)).cast("b")))
    return values, min(depth, most_depth + 1)
