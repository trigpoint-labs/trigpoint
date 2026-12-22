# SPDX-License-Identifier: Apache-2.0
"""JSON Canonicalization Scheme, RFC 8785.

dumps(value) gives the canonical UTF-8 bytes of a JSON value.
loads(data) parses JSON strictly: UTF-8 only, no duplicate names, no NaN or Infinity.
is_canonical(data) says whether data is exactly the canonical form of what it parses to.

The disc format uses a narrower profile (integers only, within +/- (2**53 - 1)); see loads(..., ints_only=True).
The number formatting here is the full RFC 8785 / ECMAScript algorithm, so the RFC's own examples pass.
"""
import functools
import itertools
import json
import math
import operator
import re

__all__ = ["JCSError", "TooDeep", "NumberToken", "dumps", "loads", "is_canonical", "MAX_SAFE_INT", "MAX_DEPTH"]

MAX_SAFE_INT = 2 ** 53 - 1
# SPEC.md section 14.2: no JSON the format reads nests arrays and objects deeper than this (part of JCS-2). The
# depth is counted before the text is parsed, so no input makes the parser, or anything that walks its value, recurse
# further.
MAX_DEPTH = 64


class JCSError(ValueError):
    """JSON this format refuses. rule: the requirement it breaks when there is a specific one ("JCS-2" for a
    duplicate name, NaN or Infinity, a lone surrogate, bytes that are not UTF-8 or U+FEFF; "JCS-3" for a number
    outside the integers JCS-3 allows), else None. repaired: for a lone surrogate only, the value parsed with each
    lone surrogate replaced by U+FFFD, so that a checker can report JCS-2 and still run its other checks."""

    def __init__(self, msg, rule=None, repaired=None):
        super().__init__(msg)
        self.rule, self.repaired = rule, repaired


class TooDeep(JCSError):
    """JSON whose arrays and objects nest deeper than MAX_DEPTH (SPEC.md section 14.2, part of JCS-2)."""

    def __init__(self):
        super().__init__("arrays and objects nested deeper than %d levels, the bound of SPEC.md section 14.2"
                         % MAX_DEPTH, "JCS-2")


_SURROGATE = re.compile("[\ud800-\udfff]")
_ESCAPED_SURROGATE = re.compile(r"\\u[dD][89a-fA-F]")       # a \uD800 to \uDFFF escape: JSON text can hold no other
_ESCAPED_BOM = re.compile(r"\\u[fF][eE][fF][fF]")          # a \uFEFF escape (it may be preceded by an escaped backslash)
# The depth scan's table: each bracket becomes one byte (2 for an opening bracket, 0 for a closing one) and every
# other byte is dropped, so that the count runs over the brackets alone.
_BRACKET_BYTES = bytes(range(256)).replace(b"[", b"\x02").replace(b"{", b"\x02") \
    .replace(b"]", b"\x00").replace(b"}", b"\x00")
_NOT_BRACKETS = bytes(c for c in range(256) if c not in b"[]{}")
_ESCAPES = {i: "\\u%04x" % i for i in range(0x20)}
_ESCAPES.update({0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r",
                 ord('"'): '\\"', ord("\\"): "\\\\"})


def _string(s):
    if _SURROGATE.search(s):
        raise JCSError("a string holds a lone surrogate", "JCS-2")
    return '"' + s.translate(_ESCAPES) + '"'


def _number(x, ints_only=False):
    """ECMAScript Number.prototype.toString for a double (RFC 8785 section 3.2.2.3). ints_only: the disc format's
    narrower profile (JCS-3): an integer beyond +/-(2**53 - 1), or any other number, raises instead of being written
    as a double, so nothing is written that loads(..., ints_only=True) would refuse."""
    if ints_only and (not isinstance(x, int) or not -MAX_SAFE_INT <= x <= MAX_SAFE_INT):
        raise JCSError("not an integer within +/-(2**53 - 1), the only numbers JCS-3 allows: %r" % (x,), "JCS-3")
    if isinstance(x, int):
        if -MAX_SAFE_INT <= x <= MAX_SAFE_INT:
            return str(x)
        try:
            x = float(x)
        except OverflowError:
            raise JCSError("an integer is too large for an IEEE 754 double", "JCS-3") from None
    if not math.isfinite(x):
        raise JCSError("NaN and Infinity are not JSON", "JCS-2")
    if x == 0:
        return "0"                                   # also minus zero
    r = repr(x)                                      # shortest digits that round-trip (as ECMAScript requires)
    sign = ""
    if r[0] == "-":
        sign, r = "-", r[1:]
    mant, _, exp = r.partition("e")
    exp = int(exp) if exp else 0
    ip, _, fp = mant.partition(".")
    digits = (ip + fp).lstrip("0")
    stripped = digits.rstrip("0")
    e10 = exp - len(fp) + (len(digits) - len(stripped))
    digits = stripped
    k = len(digits)
    n = k + e10                                      # value = 0.digits * 10**n
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        es = "+" if e >= 0 else "-"
        out = (digits if k == 1 else digits[0] + "." + digits[1:]) + "e" + es + str(abs(e))
    return sign + out


def _utf16_key(item):
    try:
        return item[0].encode("utf-16-be")
    except UnicodeEncodeError:
        raise JCSError("a property name holds a lone surrogate", "JCS-2") from None


# A large array or object is written in pieces of about this many tokens, each joined into one string as soon as it
# is complete, so the list of small strings never grows with the value: dumps holds about the size of the text it
# writes, not a pointer per token (on a manifest of 11 million empty arrays, the difference is some 250 MiB).
_CHUNK = 1 << 16


def _compact(out, mark):
    """Join out[mark:] into one string in place; the index after it is the next mark."""
    out[mark:] = ["".join(out[mark:])]
    return mark + 1


def _ser(v, out, ints_only=False):
    if v is None:
        out.append("null")
    elif v is True:
        out.append("true")
    elif v is False:
        out.append("false")
    elif isinstance(v, str):
        out.append(_string(v))
    elif isinstance(v, (int, float)):
        out.append(_number(v, ints_only))
    elif isinstance(v, dict):
        out.append("{")
        first = True
        mark = len(out)
        for k, item in sorted(v.items(), key=_utf16_key):
            if not isinstance(k, str):
                raise JCSError("a property name is not a string")
            if not first:
                out.append(",")
            first = False
            out.append(_string(k))
            out.append(":")
            _ser(item, out, ints_only)
            if len(out) - mark > _CHUNK:
                mark = _compact(out, mark)
        out.append("}")
    elif isinstance(v, (list, tuple)):
        out.append("[")
        mark = len(out)
        for i, item in enumerate(v):
            if i:
                out.append(",")
            _ser(item, out, ints_only)
            if len(out) - mark > _CHUNK:
                mark = _compact(out, mark)
        out.append("]")
    else:
        raise JCSError("not a JSON value: " + type(v).__name__)


def dumps(value, ints_only=False):
    """Canonical bytes (RFC 8785) of a JSON value. ints_only: write only integers within +/-(2**53 - 1) (the disc
    format's profile, JCS-3), raising JCSError for any other number rather than writing it as a double."""
    out = []
    _ser(value, out, ints_only)
    return "".join(out).encode("utf-8")


def _pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise JCSError("duplicate property name: " + repr(k), "JCS-2")
        d[k] = v
    return d


def _no_constant(name):
    raise JCSError(name + " is not JSON", "JCS-2")


def _no_float(text):
    raise JCSError("a number written with a fraction or an exponent: " + text[:40], "JCS-3")


class NumberToken:
    """A JSON number token written with a fraction or an exponent, kept as its text and never read as a number
    (loads(..., tokens=True), for a WebAuthn clientDataJSON: SPEC.md APR-8 step 4). It equals nothing but a token of
    the same text, so no check that wants a string, a boolean or an integer takes it for one."""
    __slots__ = ("text",)

    def __init__(self, text):
        self.text = text

    def __eq__(self, other):
        return isinstance(other, NumberToken) and other.text == self.text

    def __hash__(self):
        return hash(("NumberToken", self.text))

    def __repr__(self):
        return "NumberToken(%r)" % self.text


def _finite_float(text):
    """A number with a fraction or an exponent, read as a double: one too large for a double (1e400, which Python
    would read as Infinity) is refused, as JCS-2 refuses Infinity. Used only by loads() with neither ints_only nor
    tokens (the RFC 8785 test vectors)."""
    v = float(text)
    if not math.isfinite(v):
        raise JCSError("a number too large for a double (it would read as Infinity): " + text[:40], "JCS-2")
    return v


def _safe_int(text):
    if len(text.lstrip("-")) > 16:                   # 2**53 - 1 has 16 digits: refused before int(), whose cost
        raise JCSError("an integer outside +/-(2**53 - 1): " + text[:40], "JCS-3")   # grows faster than the text
    v = int(text)
    if not -MAX_SAFE_INT <= v <= MAX_SAFE_INT:
        raise JCSError("an integer outside +/-(2**53 - 1): " + text, "JCS-3")
    return v


def _too_deep(text):
    """Whether text nests arrays and objects deeper than MAX_DEPTH (SPEC.md section 14.2). Linear in the text, with
    no step that goes back over it: the escapes are taken out (an escaped backslash, then an escaped quote, each two
    characters, so no escaped quote is left to end a string); the text is cut at its quotes and the parts outside
    strings kept; the brackets in them are kept, as one byte each; and one pass with a counter, in C, walks those
    and stops at the first that goes past MAX_DEPTH. Each step is a single left-to-right pass of the standard
    library's own (str.replace, str.split, bytes.translate, itertools.accumulate), so no input, an unterminated
    string full of escaped quotes included, costs more than a few passes over its length. The count is exact for
    every text json.loads accepts; a text it refuses may be counted either way, and is refused either way. Most
    texts hold too few brackets to need the scan at all."""
    if text.count("[") + text.count("{") <= MAX_DEPTH:
        return False
    if "\\" in text:
        # in JSON a backslash occurs only in a string, where it and the character after it are one escape; taking
        # out the escaped backslashes first, left to right, pairs every run of backslashes as a JSON parser does
        text = text.replace("\\\\", "").replace('\\"', "")
    outside = "".join(text.split('"')[0::2])          # the parts between strings: every second part
    brackets = outside.encode("utf-8", "surrogatepass").translate(_BRACKET_BYTES, _NOT_BRACKETS)
    # the counter: +1 for each opening bracket, -1 for each closing one; any() stops at the first depth past the bound
    depths = itertools.accumulate(map(operator.sub, brackets, itertools.repeat(1)))
    return any(map(functools.partial(operator.lt, MAX_DEPTH), depths))


def _holds(v, ch):
    """Whether ch is in any string of the parsed value v, names included (v nests at most MAX_DEPTH deep)."""
    if isinstance(v, str):
        return ch in v
    if isinstance(v, list):
        return any(_holds(x, ch) for x in v)
    if isinstance(v, dict):
        return any(ch in k or _holds(x, ch) for k, x in v.items())
    return False


_DECODERS = {}


def _decoder(ints_only, tokens):
    """The json decoder loads uses, with its hooks, made once per kind (json.loads would make one per call; the
    decoder keeps no state between calls)."""
    d = _DECODERS.get((ints_only, tokens))
    if d is None:
        kw = {"object_pairs_hook": _pairs, "parse_constant": _no_constant}
        kw["parse_float"] = _no_float if ints_only else NumberToken if tokens else _finite_float
        if ints_only or tokens:
            kw["parse_int"] = _safe_int
        d = _DECODERS[(ints_only, tokens)] = json.JSONDecoder(**kw)
    return d


def loads(data, ints_only=False, tokens=False):
    """Parse JSON bytes strictly. An integer is a number token with no fraction and no exponent (`-0` among them,
    read as 0).

    ints_only: refuse every number token written with a fraction or an exponent, and every integer beyond
    +/-(2**53 - 1), refused before int() reads it (so a long run of digits costs no more than its length). This is
    how the format reads rows, the manifest, caps, refusal records (JCS-3) and the sealed-run documents (SRUN-13).
    tokens: refuse integers beyond +/-(2**53 - 1) in the same way, and keep a token with a fraction or an exponent as
    a NumberToken, its text, never converted to a float (a WebAuthn clientDataJSON, APR-8 step 4).
    Neither: fractions and exponents are read as doubles, and one too large for a double is refused (the RFC 8785
    test vectors only; no check of the format reads JSON this way). Refuses
    U+FEFF however it is written (the character itself, or the escape \\ufeff inside a string or a name), and JSON
    nested deeper than MAX_DEPTH (SPEC.md JCS-2 and section 14.2)."""
    if isinstance(data, (bytes, bytearray)):
        try:
            text = bytes(data).decode("utf-8")
        except UnicodeDecodeError:
            raise JCSError("not UTF-8", "JCS-2") from None
    else:
        text = data
    if chr(0xFEFF) in text:                          # SPEC.md JCS-2: U+FEFF anywhere, not only at the start
        raise JCSError("a byte order mark (U+FEFF)", "JCS-2")
    if _too_deep(text):
        raise TooDeep()
    try:
        value = _decoder(ints_only, tokens).decode(text)   # as json.loads(text, **those hooks), its decoder made once
    except JCSError:
        raise
    except (ValueError, RecursionError) as e:
        raise JCSError("not JSON: " + str(e).split(":")[0]) from None
    if _ESCAPED_BOM.search(text) and _holds(value, chr(0xFEFF)):
        raise JCSError("a byte order mark (U+FEFF), written as the escape \\ufeff", "JCS-2")
    if _ESCAPED_SURROGATE.search(text):              # only an escape can make a lone surrogate (UTF-8 cannot)
        fixed, found = _mend(value)
        if found:
            raise JCSError("a string holds a lone surrogate", "JCS-2", fixed)
    return value


def _mend(v):
    """(v with every lone surrogate replaced by U+FFFD, whether there was one)."""
    if isinstance(v, str):
        return (_SURROGATE.sub("\ufffd", v), True) if _SURROGATE.search(v) else (v, False)
    if isinstance(v, list):
        out, found = [], False
        for x in v:
            y, f = _mend(x)
            out.append(y)
            found = found or f
        return out, found
    if isinstance(v, dict):
        out, found = {}, False
        for k, x in v.items():
            k2, f1 = _mend(k)
            y, f2 = _mend(x)
            out[k2] = y
            found = found or f1 or f2
        return out, found
    return v, False


def is_canonical(data, ints_only=False):
    try:
        return dumps(loads(data, ints_only=ints_only)) == bytes(data)
    except JCSError:
        return False
