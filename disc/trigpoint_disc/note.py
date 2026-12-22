# SPDX-License-Identifier: Apache-2.0
"""C2SP signed notes, checkpoints and cosignatures.

    c2sp.org/signed-note          a text, a blank line, then lines "<EM DASH> <key name> <base64(key ID || signature)>"
    c2sp.org/tlog-checkpoint      the text of a note: origin, tree size, base64 root hash, then extension lines
    c2sp.org/tlog-cosignature     cosignature/v1: a witness's timestamped Ed25519 signature on a checkpoint

Key IDs, as C2SP gives them: the first 4 bytes of SHA-256(key name || 0x0A || signature type || public key).
Signature type 0x01 is Ed25519; 0x04 is an Ed25519 cosignature/v1. A disc may also name a witness of type 0x06 (an
ML-DSA-44 cosignature key, UncheckedWitnessKey), which this version reads the key of and never checks or counts.

Keys are written the way the Go note package and the C2SP specs write them:
    verifier key:  <name>+<8 hex digits of key ID>+<base64(type || public key)>
    signer key:    PRIVATE+KEY+<name>+<8 hex digits of key ID>+<base64(type || 32-byte seed)>
"""
import base64
import binascii
import contextlib
import hashlib
import re

from . import ed25519

# While a check runs (check.check), each Ed25519 signature is checked once, however many of the checks read it
# (SPEC.md section 14.2: each checkpoint's cosignatures are checked once): the results are kept here, by public key,
# message and signature, and dropped when the check ends.
_CHECKED = None


@contextlib.contextmanager
def checked_once():
    """Keep each verification's result for as long as the outermost of these lasts."""
    global _CHECKED
    outer = _CHECKED is None
    if outer:
        _CHECKED = {}
    try:
        yield
    finally:
        if outer:
            _CHECKED = None


def verify(public, msg, sig):
    """ed25519.verify, once per (key, message, signature) while a check runs."""
    if _CHECKED is None:
        return ed25519.verify(public, msg, sig)
    k = (bytes(public), bytes(msg), bytes(sig))
    if k not in _CHECKED:
        _CHECKED[k] = ed25519.verify(public, msg, sig)
    return _CHECKED[k]

__all__ = ["NoteError", "ALG_ED25519", "ALG_COSIGNATURE_V1", "EM_DASH", "key_id", "valid_name",
           "Verifier", "Signer", "SigLine", "parse_note", "sign_note", "add_signatures",
           "Checkpoint", "format_checkpoint", "parse_checkpoint",
           "cosignature_message", "cosign", "check_cosignature", "b64encode", "b64decode"]

ALG_ED25519 = 0x01
ALG_COSIGNATURE_V1 = 0x04
ALG_MLDSA44_COSIGNATURE = 0x06      # c2sp.org/tlog-checkpoint's timestamped ML-DSA-44 cosignature: a disc may name
MLDSA44_PUBLIC_SIZE = 1312          # such a witness (PWIT-2), which this version neither checks nor counts
EM_DASH = chr(0x2014)
SIG_PREFIX = (EM_DASH + " ").encode("utf-8")
MAX_SIGNATURES = 100

# Go's unicode.IsSpace: the characters a key name must not hold (with "+").
_SPACES = set(map(chr, (0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x85, 0xA0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003,
                        0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x2028, 0x2029, 0x202F, 0x205F,
                        0x3000)))


class NoteError(ValueError):
    pass


def b64encode(b):
    return base64.b64encode(b).decode("ascii")


def b64decode(s, canonical=False):
    """Standard base64 with padding. canonical: also refuse unused bits that are not zero."""
    if isinstance(s, str):
        try:
            s = s.encode("ascii")
        except UnicodeEncodeError:
            raise NoteError("base64 holds a non-ASCII character") from None
    if len(s) % 4:
        raise NoteError("base64 length is not a multiple of 4")
    try:
        out = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raise NoteError("not standard base64") from None
    if canonical and base64.b64encode(out) != s:
        raise NoteError("base64 is not in its canonical form")
    return out


def valid_name(name):
    return bool(name) and "+" not in name and not any(c in _SPACES for c in name)


def key_id(name, alg, public):
    return hashlib.sha256(name.encode("utf-8") + b"\n" + bytes([alg]) + public).digest()[:4]


class UncheckedWitnessKey:
    """A witness key of a kind this version does not check: an ML-DSA-44 cosignature key (type 0x06), as a disc may
    name one (SPEC.md PWIT-2, NOTE-2). Well-formed: <name>+<8 lowercase hex digits>+<canonical base64 of 0x06 and a
    1312-byte ML-DSA-44 public key (FIPS 204's encoding, which every 1312-byte string is)>, the name a key name
    (NOTE-1) and the key ID SHA-256(name || 0x0A || 0x06 || public key)[:4], as c2sp.org/tlog-checkpoint gives it.
    Nothing here checks a signature by it: its cosignature lines are lines of a key the checker does not know."""
    KIND = "ml-dsa-44"

    def __init__(self, name, public):
        self.name, self.public = name, bytes(public)
        self.key_id = key_id(name, ALG_MLDSA44_COSIGNATURE, self.public)

    @classmethod
    def from_vkey(cls, vkey):
        """The key a well-formed type 0x06 verifier key names; NoteError for anything else (an Ed25519 key, of type
        0x01 or 0x04, included: Verifier reads those)."""
        parts = vkey.split("+", 2) if isinstance(vkey, str) else []
        if len(parts) != 3:
            raise NoteError("a verifier key is <name>+<hex key ID>+<base64 key>")
        name, hex8, b64 = parts
        if not valid_name(name):
            raise NoteError("invalid key name: " + repr(name))
        if not re.fullmatch(r"[0-9a-f]{8}", hex8):
            raise NoteError("the key ID in a verifier key is 8 lowercase hex digits")
        raw = b64decode(b64, canonical=True)
        if not raw or raw[0] != ALG_MLDSA44_COSIGNATURE:
            raise NoteError("not an ML-DSA-44 cosignature key (type 0x06)")
        if len(raw) != 1 + MLDSA44_PUBLIC_SIZE:
            raise NoteError("an ML-DSA-44 verifier key holds 1 type byte and %d key bytes, not %d"
                            % (MLDSA44_PUBLIC_SIZE, len(raw) - 1))
        k = cls(name, raw[1:])
        if k.key_id.hex() != hex8:
            raise NoteError("the key ID in the verifier key does not match the key")
        return k

    def vkey(self):
        return "%s+%s+%s" % (self.name, self.key_id.hex(), b64encode(bytes([ALG_MLDSA44_COSIGNATURE]) + self.public))


def witness_key(vkey):
    """A witness key a disc may name (PWIT-2): a Verifier of type 0x04, or an UncheckedWitnessKey (type 0x06). NoteError
    for anything else."""
    if isinstance(vkey, str):
        parts = vkey.split("+", 2)
        if len(parts) == 3:
            try:
                raw0 = b64decode(parts[2][:4], canonical=False)[:1] if len(parts[2]) >= 4 else b""
            except NoteError:
                raw0 = b""
            if raw0 == bytes([ALG_MLDSA44_COSIGNATURE]):
                return UncheckedWitnessKey.from_vkey(vkey)
    v = Verifier.from_vkey(vkey if isinstance(vkey, str) else "")
    if v.alg != ALG_COSIGNATURE_V1:
        raise NoteError("type %#04x, not 0x04 or 0x06" % v.alg)
    return v


class Verifier:
    """A named Ed25519 public key. alg is the signature type it was written with (0x01 or 0x04)."""

    def __init__(self, name, public, alg=ALG_ED25519):
        if not valid_name(name):
            raise NoteError("invalid key name: " + repr(name))
        if len(public) != 32:
            raise NoteError("an Ed25519 public key is 32 bytes")
        if not ed25519.valid_public(bytes(public)):
            raise NoteError("not an Ed25519 public key of prime order (SPEC.md SIG-2): small-order, mixed-order "
                            "or not canonically encoded")
        if alg not in (ALG_ED25519, ALG_COSIGNATURE_V1):
            raise NoteError("unknown key type %#x" % alg)
        self.name, self.public, self.alg = name, bytes(public), alg

    @property
    def note_key_id(self):
        """The key ID of this key's plain Ed25519 note signatures (type 0x01)."""
        return key_id(self.name, ALG_ED25519, self.public)

    @property
    def cosig_key_id(self):
        """The key ID of this key's cosignature/v1 signatures (type 0x04)."""
        return key_id(self.name, ALG_COSIGNATURE_V1, self.public)

    def vkey(self):
        kid = key_id(self.name, self.alg, self.public)
        return "%s+%s+%s" % (self.name, kid.hex(), b64encode(bytes([self.alg]) + self.public))

    @classmethod
    def from_vkey(cls, vkey):
        parts = vkey.split("+", 2)                  # the base64 key may itself hold "+"
        if len(parts) != 3:
            raise NoteError("a verifier key is <name>+<hex key ID>+<base64 key>")
        name, hex8, b64 = parts
        if not re.fullmatch(r"[0-9a-f]{8}", hex8):
            raise NoteError("the key ID in a verifier key is 8 lowercase hex digits")
        raw = b64decode(b64, canonical=True)
        if len(raw) != 33:
            raise NoteError("an Ed25519 verifier key holds 1 type byte and 32 key bytes")
        v = cls(name, raw[1:], raw[0])
        if key_id(name, raw[0], raw[1:]).hex() != hex8:
            raise NoteError("the key ID in the verifier key does not match the key")
        return v

    def check(self, text, sig):
        """A plain Ed25519 note signature (type 0x01) over text."""
        return verify(self.public, text, sig)


class Signer:
    """A named Ed25519 private key (a 32-byte seed)."""

    def __init__(self, name, seed, alg=ALG_ED25519):
        if not valid_name(name):
            raise NoteError("invalid key name: " + repr(name))
        if len(seed) != 32:
            raise NoteError("an Ed25519 seed is 32 bytes")
        self.name, self.seed, self.alg = name, bytes(seed), alg
        self.public = ed25519.public_key(self.seed)

    def verifier(self):
        return Verifier(self.name, self.public, self.alg)

    def skey(self):
        kid = key_id(self.name, self.alg, self.public)
        return "PRIVATE+KEY+%s+%s+%s" % (self.name, kid.hex(), b64encode(bytes([self.alg]) + self.seed))

    @classmethod
    def from_skey(cls, skey):
        parts = skey.strip().split("+", 4)
        if len(parts) != 5 or parts[0] != "PRIVATE" or parts[1] != "KEY":
            raise NoteError("a signer key is PRIVATE+KEY+<name>+<hex key ID>+<base64 key>")
        name, hex8, b64 = parts[2:]
        raw = b64decode(b64)
        if len(raw) != 33 or raw[0] not in (ALG_ED25519, ALG_COSIGNATURE_V1):
            raise NoteError("not an Ed25519 signer key")
        s = cls(name, raw[1:], raw[0])
        if key_id(name, raw[0], s.public).hex() != hex8:
            raise NoteError("the key ID in the signer key does not match the key")
        return s

    def sign(self, text):
        return ed25519.sign(self.seed, text)


class SigLine:
    """One signature line of a note: name, 4-byte key ID, signature bytes (after the key ID), and the raw line."""

    def __init__(self, name, kid, sig, raw):
        self.name, self.kid, self.sig, self.raw = name, kid, sig, raw

    def __repr__(self):
        return "SigLine(%r, %s)" % (self.name, self.kid.hex())


def parse_note(msg):
    """Split a signed note into (text, [SigLine]) by the rules of c2sp.org/signed-note. Checks the form only:
    no signature is checked here. Every signature line's base64 must be canonical (C2SP; Go's note package is more
    lenient), whoever's key it is. Raises NoteError."""
    if not isinstance(msg, (bytes, bytearray)):
        raise NoteError("a note is bytes")
    msg = bytes(msg)
    try:
        s = msg.decode("utf-8")
    except UnicodeDecodeError:
        raise NoteError("a note is not UTF-8") from None
    for c in s:
        if c < " " and c != "\n":
            raise NoteError("a note holds a control character")
    split = msg.rfind(b"\n\n")
    if split < 0:
        raise NoteError("a note has no blank line before its signatures")
    text, sigs = msg[:split + 1], msg[split + 2:]
    if not sigs or not sigs.endswith(b"\n"):
        raise NoteError("a note's signature block is empty or does not end in a newline")
    lines = sigs[:-1].split(b"\n")
    if len(lines) > MAX_SIGNATURES:
        raise NoteError("a note has more than %d signatures" % MAX_SIGNATURES)
    out = []
    for raw in lines:
        if not raw.startswith(SIG_PREFIX):
            raise NoteError("a signature line does not start with an em dash and a space")
        name, sep, b64 = raw[len(SIG_PREFIX):].decode("utf-8").partition(" ")
        if not sep or not valid_name(name) or not b64:
            raise NoteError("a signature line is not <name> <base64>")
        blob = b64decode(b64, canonical=True)         # c2sp.org/signed-note: decoders reject non-canonical base64
        if len(blob) < 5:
            raise NoteError("a signature is shorter than 5 bytes")
        out.append(SigLine(name, blob[:4], blob[4:], raw + b"\n"))
    return text, out


def _sig_line(name, kid, sig):
    return SIG_PREFIX + name.encode("utf-8") + b" " + b64encode(kid + sig).encode("ascii") + b"\n"


def sign_note(text, signers):
    """A note with one Ed25519 signature line per signer, in the order given."""
    if isinstance(text, str):
        text = text.encode("utf-8")
    if not text.endswith(b"\n"):
        raise NoteError("a note's text ends in a newline")
    out = text + b"\n"
    for s in signers:
        out += _sig_line(s.name, key_id(s.name, ALG_ED25519, s.public), s.sign(text))
    parse_note(out)
    return out


def add_signatures(note, lines):
    """Append signature lines (bytes, each ending in a newline) to a signed note, skipping exact repeats."""
    text, sigs = parse_note(note)
    have = {s.raw for s in sigs}
    out = note
    for ln in lines:
        if ln not in have:
            out += ln
            have.add(ln)
    parse_note(out)
    return out


class Checkpoint:
    def __init__(self, origin, size, root, extensions=()):
        self.origin, self.size, self.root, self.extensions = origin, size, root, tuple(extensions)

    def text(self):
        return format_checkpoint(self.origin, self.size, self.root, self.extensions)


def format_checkpoint(origin, size, root, extensions=()):
    if not origin or "\n" in origin:
        raise NoteError("a checkpoint origin is one non-empty line")
    if len(root) != 32:
        raise NoteError("a root hash is 32 bytes")
    lines = [origin, str(int(size)), b64encode(root)] + list(extensions)
    return ("\n".join(lines) + "\n").encode("utf-8")


def parse_checkpoint(text):
    """c2sp.org/tlog-checkpoint body: origin, size (decimal, no leading zeros), base64 32-byte root, then
    extension lines. Returns a Checkpoint. Raises NoteError."""
    try:
        s = text.decode("utf-8")
    except UnicodeDecodeError:
        raise NoteError("a checkpoint is not UTF-8") from None
    if not s.endswith("\n"):
        raise NoteError("a checkpoint does not end in a newline")
    lines = s[:-1].split("\n")
    if len(lines) < 3:
        raise NoteError("a checkpoint has fewer than three lines")
    origin, size, root = lines[:3]
    if not origin:
        raise NoteError("a checkpoint origin is empty")
    if not re.fullmatch(r"0|[1-9][0-9]{0,19}", size) or int(size) >= 2 ** 64:
        raise NoteError("a checkpoint size is not a decimal number without leading zeros")
    r = b64decode(root, canonical=True)
    if len(r) != 32:
        raise NoteError("a checkpoint root hash is not 32 bytes")
    ext = lines[3:]
    if any(not e for e in ext):
        raise NoteError("a checkpoint extension line is empty")
    return Checkpoint(origin, int(size), r, ext)


def cosignature_message(text, timestamp):
    """The bytes a cosignature/v1 signs: "cosignature/v1\\ntime <T>\\n" followed by the checkpoint text."""
    if not 0 <= timestamp < 2 ** 64:
        raise NoteError("a timestamp is a 64-bit unsigned number")
    return b"cosignature/v1\ntime " + str(int(timestamp)).encode("ascii") + b"\n" + text


def cosign(text, signer, timestamp):
    """A cosignature/v1 signature line (bytes) on a checkpoint text by a witness signer."""
    parse_checkpoint(text)
    sig = ed25519.sign(signer.seed, cosignature_message(text, timestamp))
    kid = key_id(signer.name, ALG_COSIGNATURE_V1, signer.public)
    return _sig_line(signer.name, kid, int(timestamp).to_bytes(8, "big") + sig)


def check_cosignature(text, line, verifier):
    """If `line` (a SigLine) is a valid cosignature/v1 by `verifier` on checkpoint `text`, its timestamp;
    otherwise None."""
    if line.name != verifier.name or line.kid != verifier.cosig_key_id or len(line.sig) != 8 + 64:
        return None
    ts = int.from_bytes(line.sig[:8], "big")
    if verify(verifier.public, cosignature_message(text, ts), line.sig[8:]):
        return ts
    return None
