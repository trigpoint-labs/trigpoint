# SPDX-License-Identifier: Apache-2.0
"""The sealed login store: one file per login, sealed with the daemon's envelope code (X25519, HKDF-SHA256,
XChaCha20-Poly1305) to a store key that only the broker's user can read.

    STORE/store.key           the store key (X25519, hex), 0600
    STORE/<name>.login        {"v": 1, "login": name, "added": ..., "env": <sealed envelope>}, 0600

The login's name is bound into each envelope (its additional data), so one sealed file can't stand in for another's.
A token is never written anywhere else: not a log line, not the broker's state, not a command line.
"""
import os
import re
import time

from . import fsutil

LOGIN_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
MAX_SECRET = 8000                # a GitHub App line (its key in base64) fits; read_secret reads 8192


def _crypto():
    from trigpoint_daemon import tpcrypto
    return tpcrypto


class StoreError(Exception):
    pass


class Store:
    def __init__(self, path):
        self.path = os.path.abspath(path)

    # ------------------------------------------------------------------ the key
    def _key_path(self):
        return os.path.join(self.path, "store.key")

    def ensure_key(self):
        fsutil.private_dir(self.path)
        p = self._key_path()
        if not os.path.exists(p):
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(os.urandom(32).hex() + "\n")
        return p

    def _secret_key(self):
        fsutil.private_dir(self.path)
        raw = fsutil.read_private(self._key_path(), 200).decode("ascii", "replace").strip()
        if not re.fullmatch(r"[0-9a-f]{64}", raw):
            raise StoreError("the store key isn't one (64 hex digits)")
        return bytes.fromhex(raw)

    def public_key(self):
        return _crypto().x25519_public(self._secret_key())

    # ------------------------------------------------------------------ logins
    def _login_path(self, name):
        if not isinstance(name, str) or not LOGIN_NAME.fullmatch(name):
            raise StoreError("a login's name is 1 to 32 of a-z, 0-9 and -, starting with a letter or digit")
        return os.path.join(self.path, name + ".login")

    @staticmethod
    def _aad(name):
        return b"trigpoint-broker-login\n" + name.encode()

    def add(self, name, secret):
        """Seal a login and keep it. The secret is a str of printable characters, no spaces, at most 4 KB."""
        p = self._login_path(name)
        if not isinstance(secret, str) or not secret or len(secret) > MAX_SECRET or \
                any(not ("!" <= c <= "~") for c in secret):
            raise StoreError("a login is one line of printable characters with no spaces, at most %d" % MAX_SECRET)
        self.ensure_key()
        env = _crypto().seal(self.public_key(), secret.encode(), self._aad(name))
        fsutil.write_json(p, {"v": 1, "login": name, "added": int(time.time()), "env": env})
        return p

    def remove(self, name):
        p = self._login_path(name)
        try:
            os.unlink(p)
            return True
        except FileNotFoundError:
            return False

    def names(self):
        try:
            return sorted(f[:-6] for f in os.listdir(self.path) if f.endswith(".login") and
                          LOGIN_NAME.fullmatch(f[:-6]))
        except FileNotFoundError:
            return []

    def info(self, name):
        j = fsutil.read_json(self._login_path(name))
        return None if j is None else {"login": name, "added": j.get("added")}

    def open(self, name):
        """The login's secret, or None when there's no login of that name. A file that doesn't open (another login's,
        changed, sealed to another key) is refused."""
        j = fsutil.read_json(self._login_path(name))
        if j is None:
            return None
        if not isinstance(j, dict) or j.get("v") != 1 or j.get("login") != name or not isinstance(j.get("env"), dict):
            raise StoreError("the login file for %s isn't one the store wrote" % name)
        try:
            return _crypto().open_envelope(self._secret_key(), j["env"], self._aad(name)).decode()
        except (ValueError, KeyError, TypeError) as e:
            raise StoreError("the login file for %s doesn't open with this store's key (%s)" % (name, type(e).__name__))

    def stamp(self, name):
        return fsutil.mtime(self._login_path(name))
