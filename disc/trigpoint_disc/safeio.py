# SPDX-License-Identifier: Apache-2.0
"""Every file access inside a folder that a command does not own whole: a place, a witness's state folder, and the
folder an output file goes in.

The folder itself (the root) is the path the user gave, and is opened as it is. Nothing inside it is reached by a
joined path string: each path is opened one name at a time, from the descriptor of the folder above it, with
O_NOFOLLOW (and O_DIRECTORY for a folder). So no read, write, append, replace, listing or new folder goes through a
symbolic link, and none can land outside the root.

Every file is opened with O_NOFOLLOW and O_NONBLOCK, after an lstat by the folder's descriptor, and checked with
fstat once open: anything but a regular file (a link, a FIFO, a socket, a device) is refused at once (Unsafe, which
names SPEC.md MEM-6), so no command blocks on one or opens one through a link. A file written in place (a log's
rows appended) is also refused when it is a hard link, which would write the same bytes under another name. A file
replaced whole is written first to a temporary name ("~tmp-", outside MEM-1's characters, so never a member path)
in the same real folder, by that folder's descriptor, then renamed over its name by the same descriptor.

    root = Root(path)
    root.read("logs/lock.jsonl")             # bytes, or None if nothing is there
    root.kind("papers")                      # "file", "dir" or None; Unsafe for anything else
    root.listdir("witness/record")           # names, or None if the folder is not there
    root.write("lock/caps.json", data)       # replace whole (folders above made as needed)
    root.append("logs/record.jsonl", data)   # add at the end of a regular file of one name
    root.remove("papers/old.md")
    root.walk()                              # [(path, kind, nlink)] of everything in it, nothing followed
    root.writable(path, append=False)        # Unsafe now, before anything is written, if a write there would be
"""
import errno
import os
import secrets
import struct
import stat

NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
NONBLOCK = getattr(os, "O_NONBLOCK", 0)
DIRECTORY = getattr(os, "O_DIRECTORY", 0)
CLOEXEC = getattr(os, "O_CLOEXEC", 0)

# A file being written goes first to a name no member path can have ("~" is outside MEM-1's characters), in the
# folder it goes in, then takes its own name. A file left by a write that stopped part way is never taken for a
# member (a checker refuses it under MEM-1).
TMP_PREFIX = "~tmp-"
# The temporary files this process is writing now (absolute paths): the only "~tmp-" files a command passes over
# when it lists a place's members (place.member_files). Any other "~tmp-" file (one a write killed part way left) is
# a stray file like any other, which sign refuses and the checker fails (MEM-1).
IN_PROGRESS = set()
# The writers' lock of a place (place.writer_lock): an empty regular file of this name at the place's top, with one
# name, is no member and no stray. A walk of a place passes over it, so the checker, a writer's MEM-6 check, the members sign
# lists, the strays rule and export never see it. No member path is this one (MEM-2 and SRUN-2 allow no member at the
# top but the manifest's two files). Anything else of this name (a link, a folder, a hard link, a file with bytes in
# it) is judged as before.
WRITER_LOCK = ".writer-lock"


class DiscError(Exception):
    """A refusal by a rule of the format (trigpoint-disc and trigpoint-witness exit 1, with one line naming it)."""


class Unsafe(DiscError):
    """A path inside the folder that is a symbolic link, or not a regular file or folder (a FIFO, a socket, a
    device), or a hard link where a file is written in place, or a file where a folder is (or the reverse): refused
    at once, before anything is read through it or written, naming the rule (MEM-6, or MEM-1 for a file where a
    folder is)."""

    def __init__(self, rel, what, rule="MEM-6", where="place"):
        self.rel, self.what, self.rule, self.where = rel, what, rule, where
        cite = " (SPEC.md %s)" % rule if where == "place" else ""
        super().__init__(
            "%s in the %s is %s: a %s holds regular files and folders only, and no command reads, writes or lists "
            "anything through a link, or opens anything else%s: nothing was written"
            % (_quote(rel), where, what, where, cite))


UNLISTED = ("a folder of the %s cannot be listed (%s), so the %s was not read whole and no command can show that it "
            "holds nothing but the disc's files (MEM-6)")


class Unlisted(OSError):
    """A folder that could not be listed (a folder of mode 000, say). A checker has not read the place whole, so it
    gives no result (exit 2, SPEC.md MEM-6 and VER-8): it never judges the part it could read."""


def _quote(rel):
    return repr(rel)


def describe(mode):
    """(what, rule) for a file that is not what a place holds there."""
    if stat.S_ISLNK(mode):
        return "a symbolic link", "MEM-6"
    if stat.S_ISFIFO(mode):
        return "a FIFO (a named pipe)", "MEM-6"
    if stat.S_ISSOCK(mode):
        return "a socket", "MEM-6"
    if stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
        return "a device", "MEM-6"
    if stat.S_ISDIR(mode):
        return "a folder, where a file belongs", "MEM-1"
    if stat.S_ISREG(mode):
        return "a file, where a folder belongs", "MEM-1"
    return "not a regular file or folder", "MEM-6"


_STAT_KEY = struct.Struct("<QQQqq")


def stat_key(st):
    """A file's stat key, as a writer keeps it (40 bytes): its device, inode, size, ctime and mtime, the times in
    nanoseconds. Any write to a file moves its ctime, which no caller can set."""
    return _STAT_KEY.pack(st.st_dev, st.st_ino, st.st_size, st.st_ctime_ns, st.st_mtime_ns)


def stat_key_size(key):
    return _STAT_KEY.unpack(key)[2]


def split(rel):
    """A path inside the root as its names. A name that is empty, . or .., or holds a NUL or the system's separator,
    is no path inside the root: refused (Unsafe, MEM-1), never resolved."""
    parts = rel.split("/")
    for p in parts:
        if p in ("", ".", "..") or "\0" in p or (os.sep != "/" and os.sep in p) or (os.altsep and os.altsep in p):
            raise Unsafe(rel, "not a path inside it", "MEM-1")
    return parts


# Whether this system can open a path from a folder's descriptor (POSIX). Elsewhere the commands that read or write
# in a place refuse to run, rather than follow a link.
SUPPORTED = (os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd and os.mkdir in os.supports_dir_fd
             and os.unlink in os.supports_dir_fd and os.rename in os.supports_dir_fd and NOFOLLOW != 0
             and os.listdir in os.supports_fd)


def supported():
    return SUPPORTED


def _listdir(dfd, rel):
    """The names in the folder open as dfd (rel: its path inside the root, "" for the root itself)."""
    return os.listdir(dfd)


# A folder whose path inside the root is longer than this many bytes can hold no member (MEM-1: a member path is
# at most 100 bytes, and one inside such a folder is longer): walk lists it as DEEP and does not go into it.
MAX_FOLDER_PATH = 100
DEEP = "deep"


class Root:
    """A folder the user named (a place, a witness's state folder), reached only from its own descriptor. where:
    the word its refusals use ("place", "witness state folder", "folder")."""

    def __init__(self, path, where="place"):
        self.path = path
        self.where = where

    # ------------------------------------------------------------ descriptors

    def _unsafe(self, rel, mode):
        if mode == DEEP:
            return Unsafe(rel, "a folder whose path is longer than 100 bytes, deeper than any member can be (it was "
                               "not walked)", "MEM-1", self.where)
        what, rule = describe(mode)
        return Unsafe(rel, what, rule, self.where)

    def _open_root(self):
        if not supported():
            raise OSError(errno.ENOSYS, "this system cannot open a file from a folder's descriptor, so no command "
                                        "here can write in a place without following links", self.path)
        return os.open(self.path, os.O_RDONLY | DIRECTORY | CLOEXEC)

    def _lstat(self, name, dfd):
        try:
            return os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            return None

    def _dir(self, parts, create=False):
        """A descriptor of the folder `parts` (a list of names) inside the root, each name opened from the folder
        above it with O_NOFOLLOW and O_DIRECTORY; None if one is not there (create False), else made. Unsafe for a
        name that is a link or not a folder. The caller closes it."""
        fd = self._open_root()
        try:
            for i, name in enumerate(parts):
                rel = "/".join(parts[:i + 1])
                st = self._lstat(name, fd)
                if st is None:
                    if not create:
                        os.close(fd)
                        return None
                    try:
                        os.mkdir(name, 0o755, dir_fd=fd)
                    except FileExistsError:
                        pass
                    st = self._lstat(name, fd)
                    if st is None:
                        raise FileNotFoundError(errno.ENOENT, "a folder made here is gone", os.path.join(
                            self.path, *parts[:i + 1]))
                if not stat.S_ISDIR(st.st_mode):
                    raise self._unsafe(rel, st.st_mode)
                try:
                    nfd = os.open(name, os.O_RDONLY | DIRECTORY | NOFOLLOW | CLOEXEC | NONBLOCK, dir_fd=fd)
                except OSError as e:
                    if e.errno in (errno.ELOOP, errno.ENOTDIR, errno.EMLINK):
                        st = self._lstat(name, fd)
                        raise self._unsafe(rel, st.st_mode if st else stat.S_IFLNK) from None
                    raise
                os.close(fd)
                fd = nfd
                if not stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise self._unsafe(rel, os.fstat(fd).st_mode)
            return fd
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    def _open_file(self, dfd, name, rel, flags, mode=0o644, hard_links=True):
        """A descriptor of the regular file `name` in the folder dfd, opened with flags | O_NOFOLLOW | O_NONBLOCK
        (O_NONBLOCK is then cleared); None if it is not there (and flags do not hold O_CREAT). Unsafe for anything
        but a regular file, checked before it is opened (lstat) and after (fstat); and, with hard_links False, for a
        regular file with another name."""
        st = self._lstat(name, dfd)
        if st is not None and not stat.S_ISREG(st.st_mode):
            raise self._unsafe(rel, st.st_mode)
        if st is None and not flags & os.O_CREAT:
            return None
        try:
            fd = os.open(name, flags | NOFOLLOW | NONBLOCK | CLOEXEC, mode, dir_fd=dfd)
        except FileNotFoundError:
            return None
        except OSError as e:
            if e.errno in (errno.ELOOP, errno.ENXIO, errno.EISDIR, errno.ENOTDIR, errno.EOPNOTSUPP,
                           errno.ENODEV, errno.ETXTBSY):
                st = self._lstat(name, dfd)
                raise self._unsafe(rel, st.st_mode if st else stat.S_IFLNK) from None
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise self._unsafe(rel, st.st_mode)
            if not hard_links and st.st_nlink > 1:
                raise Unsafe(rel, "a hard link (a file with %d names)" % st.st_nlink, "MEM-6", self.where)
            os.set_blocking(fd, True)
        except BaseException:
            os.close(fd)
            raise
        return fd

    # ------------------------------------------------------------ reading

    def kind(self, rel):
        """"file", "dir" or None (nothing there); Unsafe for a link or anything else, and for a folder above it that
        is not one."""
        parts = split(rel)
        dfd = self._dir(parts[:-1])
        if dfd is None:
            return None
        try:
            st = self._lstat(parts[-1], dfd)
        finally:
            os.close(dfd)
        if st is None:
            return None
        if stat.S_ISREG(st.st_mode):
            return "file"
        if stat.S_ISDIR(st.st_mode):
            return "dir"
        raise self._unsafe(rel, st.st_mode)

    def exists(self, rel):
        return self.kind(rel) is not None

    def read(self, rel):
        """The bytes of the regular file at rel, or None if nothing is there."""
        parts = split(rel)
        dfd = self._dir(parts[:-1])
        if dfd is None:
            return None
        try:
            fd = self._open_file(dfd, parts[-1], rel, os.O_RDONLY)
        finally:
            os.close(dfd)
        if fd is None:
            return None
        with os.fdopen(fd, "rb") as f:
            return f.read()

    def read_many(self, folder, names):
        """(name, bytes or None) for each regular file `name` of the root's folder `folder`, in the order given: the
        folder opened once, each file reached from it as read() reaches one (never through a link; Unsafe for
        anything that is not a regular file), read whole, and closed before the next is opened."""
        parts = split(folder) if folder else []
        dfd = self._dir(parts)
        if dfd is None:
            for name in names:
                yield name, None
            return
        try:
            for name in names:
                fd = self._open_file(dfd, name, (folder + "/" + name) if folder else name, os.O_RDONLY)
                if fd is None:
                    yield name, None
                    continue
                with os.fdopen(fd, "rb") as f:
                    b = f.read()
                yield name, b
        finally:
            os.close(dfd)

    def open_read(self, rel):
        """The regular file at rel opened for reading (a binary file object, to read in parts), or None if nothing
        is there: reached as read() reaches it, never through a link."""
        parts = split(rel)
        dfd = self._dir(parts[:-1])
        if dfd is None:
            return None
        try:
            fd = self._open_file(dfd, parts[-1], rel, os.O_RDONLY)
        finally:
            os.close(dfd)
        if fd is None:
            return None
        return os.fdopen(fd, "rb")

    def stat(self, rel):
        """os.lstat of the regular file at rel, by its folder's descriptor (nothing followed), or None if nothing is
        there; Unsafe for anything that is not a regular file."""
        parts = split(rel)
        dfd = self._dir(parts[:-1])
        if dfd is None:
            return None
        try:
            st = self._lstat(parts[-1], dfd)
        finally:
            os.close(dfd)
        if st is not None and not stat.S_ISREG(st.st_mode):
            raise self._unsafe(rel, st.st_mode)
        return st

    def listdir(self, rel=None):
        """The names in the folder at rel (the root itself if None), sorted; None if it is not there. Unsafe for a
        link or a file where the folder is."""
        parts = split(rel) if rel else []
        dfd = self._dir(parts)
        if dfd is None:
            return None
        try:
            return sorted(_listdir(dfd, "/".join(parts)))
        except OSError as e:
            raise Unlisted(e.errno, "a folder of the %s cannot be listed (%s)" % (self.where, e.strerror or e),
                           os.path.join(self.path, *parts)) from None
        finally:
            os.close(dfd)

    def walk(self, limit=None, stats=None):
        """Every entry in the root, nothing followed, as [(path, kind, nlink)] in name order: kind is "file", "dir",
        DEEP, or the st_mode of anything else (a link, a FIFO, a socket, a device), which is listed and never opened.
        A folder that cannot be listed raises Unlisted (OSError). With limit, the walk stops once it has listed more
        than `limit` entries that are not folders (a checker's bound, MEM-7: it reads no file of a place beyond it).
        In a place, the writers' lock file (WRITER_LOCK, an empty regular file with one name at the top) is not
        listed.
        stats: a dict, given to be filled with each regular file's stat_key, by its path (a writer's record of it).

        The walk is a loop over a stack, never a call per folder level, so no depth of folders exhausts the
        interpreter. It holds one open folder per level it is in, and it never goes below a folder whose path is
        longer than MEM-1's 100 bytes: no member can be inside such a folder, so it is listed as DEEP (refused,
        naming MEM-1) and not walked. So at most about 50 folders are open at once, whatever the tree."""
        out, files = [], 0
        fd = self._open_root()
        stack = []                    # [(folder descriptor, its path, the names in it not yet visited)]
        try:
            stack.append((fd, "", self._names(fd, "")))
            fd = None
            while stack:
                dfd, prefix, names = stack[-1]
                if not names:
                    stack.pop()
                    os.close(dfd)
                    continue
                name = names.pop()
                rel = prefix + "/" + name if prefix else name
                st = self._lstat(name, dfd)
                if st is None:
                    continue
                if (not prefix and name == WRITER_LOCK and self.where == "place" and stat.S_ISREG(st.st_mode)
                        and st.st_nlink == 1 and st.st_size == 0):
                    continue                     # the place's writer lock: no member, never read (SPEC.md MEM-6)
                if stat.S_ISDIR(st.st_mode):
                    if len(os.fsencode(rel)) > MAX_FOLDER_PATH:
                        out.append((rel, DEEP, st.st_nlink))
                        continue
                    try:
                        fd = os.open(name, os.O_RDONLY | DIRECTORY | NOFOLLOW | CLOEXEC | NONBLOCK, dir_fd=dfd)
                    except OSError as e:
                        if e.errno in (errno.ELOOP, errno.ENOTDIR):
                            out.append((rel, stat.S_IFLNK, st.st_nlink))
                            continue
                        raise Unlisted(e.errno, UNLISTED % (self.where, e.strerror or e, self.where),
                                       os.path.join(self.path, rel)) from None
                    out.append((rel, "dir", st.st_nlink))
                    stack.append((fd, rel, self._names(fd, rel)))
                    fd = None
                elif stat.S_ISREG(st.st_mode):
                    out.append((rel, "file", st.st_nlink))
                    if stats is not None:
                        stats[rel] = stat_key(st)
                else:
                    out.append((rel, st.st_mode, st.st_nlink))
                if limit is not None and out[-1][1] != "dir":
                    files += 1
                    if files > limit:
                        break
        finally:
            for dfd, _, _ in stack:
                os.close(dfd)
            if fd is not None:
                os.close(fd)
        return out

    def _names(self, dfd, prefix):
        """The names in the folder open as dfd, in reverse name order (the walk takes them from the end)."""
        try:
            return sorted(_listdir(dfd, prefix), reverse=True)
        except OSError as e:
            raise Unlisted(e.errno, UNLISTED % (self.where, e.strerror or e, self.where),
                           os.path.join(self.path, *prefix.split("/")) if prefix else self.path) from None

    def scan(self, hard_links=False, stats=None):
        """Unsafe for the first entry of the root that is not a regular file or a folder (or, with hard_links False,
        a regular file with another name): the check every command that writes in the folder makes first. stats: as
        walk's."""
        for rel, kind, nlink in self.walk(stats=stats):
            if kind not in ("file", "dir"):
                raise self._unsafe(rel, kind)
            if kind == "file" and nlink > 1 and not hard_links and not rel.split("/")[-1].startswith(TMP_PREFIX):
                raise Unsafe(rel, "a hard link (a file with %d names)" % nlink, "MEM-6", self.where)

    # ------------------------------------------------------------ writing

    def writable(self, rel, append=False):
        """Unsafe now, before anything is written, if a write at rel would be refused: a folder above it that is a
        link or a file, or something at rel that is not a regular file (with append, one with another name too).
        Folders that are not there yet are fine: a write makes them."""
        parts = split(rel)
        fd = self._open_root()
        try:
            for i, name in enumerate(parts):
                sub = "/".join(parts[:i + 1])
                st = self._lstat(name, fd)
                if st is None:
                    return
                last = i == len(parts) - 1
                if last:
                    if not stat.S_ISREG(st.st_mode):
                        raise self._unsafe(sub, st.st_mode)
                    if append and st.st_nlink > 1:
                        raise Unsafe(sub, "a hard link (a file with %d names)" % st.st_nlink, "MEM-6", self.where)
                    return
                if not stat.S_ISDIR(st.st_mode):
                    raise self._unsafe(sub, st.st_mode)
                try:
                    nfd = os.open(name, os.O_RDONLY | DIRECTORY | NOFOLLOW | CLOEXEC | NONBLOCK, dir_fd=fd)
                except OSError as e:
                    if e.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise self._unsafe(sub, stat.S_IFLNK) from None
                    raise
                os.close(fd)
                fd = nfd
        finally:
            os.close(fd)

    def mkdirs(self, rel):
        """Make the folder at rel and every folder above it that is not there."""
        os.close(self._dir(split(rel), create=True))

    def write(self, rel, data, mode=0o644, new=False, sync=False, one_name=False):
        """Replace the file at rel with data, whole: written to a temporary name in the same folder (by its
        descriptor), then renamed over rel (by the same descriptor). Folders above it are made as needed. Unsafe
        for something at rel that is not a regular file (with one_name, also for a regular file with another name:
        a hard link). new: refuse (FileExistsError) if anything is at rel. sync: the file and its folder are
        flushed to the disk before this returns. Returns the file's os.stat once it has its name."""
        parts = split(rel)
        dfd = self._dir(parts[:-1], create=True)
        try:
            name = parts[-1]
            st = self._lstat(name, dfd)
            if st is not None:
                if new:
                    raise FileExistsError(errno.EEXIST, "a file is already there", os.path.join(self.path, *parts))
                if not stat.S_ISREG(st.st_mode):
                    raise self._unsafe(rel, st.st_mode)
                if one_name and st.st_nlink > 1:
                    raise Unsafe(rel, "a hard link (a file with %d names)" % st.st_nlink, "MEM-6", self.where)
            for _ in range(100):
                tmp = TMP_PREFIX + secrets.token_hex(8)
                try:
                    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW | CLOEXEC, 0o600, dir_fd=dfd)
                    break
                except FileExistsError:
                    continue
            else:
                raise FileExistsError(errno.EEXIST, "no temporary name is free", os.path.join(self.path, *parts))
            mine = os.path.join(self.path, *(parts[:-1] + [tmp]))
            IN_PROGRESS.add(mine)
            keep = os.dup(fd)                  # to stat the file once it has its name (what write returns)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                    os.fchmod(f.fileno(), mode)
                    if sync:
                        f.flush()
                        os.fsync(f.fileno())
                if new:
                    try:
                        os.link(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
                    except OSError as e:
                        if e.errno == errno.EEXIST:
                            raise FileExistsError(errno.EEXIST, "a file is already there",
                                                  os.path.join(self.path, *parts)) from None
                        if os.path.exists(os.path.join(self.path, *parts)):
                            raise
                        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)   # no hard links here
                    else:
                        os.unlink(tmp, dir_fd=dfd)
                else:
                    os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
                if sync:
                    try:
                        os.fsync(dfd)
                    except OSError:
                        pass
                return os.fstat(keep)
            except BaseException:
                try:
                    os.unlink(tmp, dir_fd=dfd)
                except OSError:
                    pass
                raise
            finally:
                IN_PROGRESS.discard(mine)
                os.close(keep)
        finally:
            os.close(dfd)

    def append(self, rel, data):
        """Add data at the end of the regular file at rel (one name: a hard link is refused). FileNotFoundError if
        it is not there. Returns the file's os.stat just before and just after the write (by its descriptor)."""
        parts = split(rel)
        dfd = self._dir(parts[:-1])
        if dfd is None:
            raise FileNotFoundError(errno.ENOENT, "no folder for it", os.path.join(self.path, *parts))
        try:
            fd = self._open_file(dfd, parts[-1], rel, os.O_WRONLY | os.O_APPEND, hard_links=False)
        finally:
            os.close(dfd)
        if fd is None:
            raise FileNotFoundError(errno.ENOENT, "not there", os.path.join(self.path, *parts))
        with os.fdopen(fd, "wb") as f:
            before = os.fstat(f.fileno())
            f.write(data)
            f.flush()
            return before, os.fstat(f.fileno())

    def remove(self, rel):
        """Remove the regular file at rel (Unsafe for anything else; FileNotFoundError if nothing is there)."""
        parts = split(rel)
        dfd = self._dir(parts[:-1])
        if dfd is None:
            raise FileNotFoundError(errno.ENOENT, "not there", os.path.join(self.path, *parts))
        try:
            st = self._lstat(parts[-1], dfd)
            if st is None:
                raise FileNotFoundError(errno.ENOENT, "not there", os.path.join(self.path, *parts))
            if not stat.S_ISREG(st.st_mode):
                raise self._unsafe(rel, st.st_mode)
            os.unlink(parts[-1], dir_fd=dfd)
        finally:
            os.close(dfd)

    def write_temp(self, folder, data, mode=0o644):
        """Write data, synced, to a new file under a temporary name ("~tmp-" and 16 hex digits) in the root's folder
        `folder` (by its descriptor); returns its path, which is in IN_PROGRESS until the caller takes it out (after
        it has given the file its name with rename)."""
        parts = split(folder) if folder else []
        dfd = self._dir(parts, create=True)
        try:
            for _ in range(100):
                tmp = TMP_PREFIX + secrets.token_hex(8)
                try:
                    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW | CLOEXEC, 0o600, dir_fd=dfd)
                    break
                except FileExistsError:
                    continue
            else:
                raise FileExistsError(errno.EEXIST, "no temporary name is free", os.path.join(self.path, *parts))
            rel = "/".join(parts + [tmp])
            IN_PROGRESS.add(os.path.join(self.path, *(parts + [tmp])))
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                    os.fchmod(f.fileno(), mode)
                    f.flush()
                    os.fsync(f.fileno())
            except BaseException:
                IN_PROGRESS.discard(os.path.join(self.path, *(parts + [tmp])))
                try:
                    os.unlink(tmp, dir_fd=dfd)
                except OSError:
                    pass
                raise
            return rel
        finally:
            os.close(dfd)

    def write_stream(self, rel, chunks, mode=0o644, sync=True, before_rename=None):
        """Replace the file at rel with the bytes chunks gives, in parts, never held whole: written to a temporary
        name in the same folder (by its descriptor), synced, then renamed over rel, and the folder synced. Unsafe for
        something at rel that is not a regular file. If chunks raises, no file is left and rel is as it was.
        before_rename(), if given, is called once the chunks are written and gives bytes to add after them (or
        raises: no file is left). Returns the file's os.stat once it has its name."""
        parts = split(rel)
        dfd = self._dir(parts[:-1], create=True)
        try:
            st = self._lstat(parts[-1], dfd)
            if st is not None and not stat.S_ISREG(st.st_mode):
                raise self._unsafe(rel, st.st_mode)
            for _ in range(100):
                tmp = TMP_PREFIX + secrets.token_hex(8)
                try:
                    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW | CLOEXEC, 0o600, dir_fd=dfd)
                    break
                except FileExistsError:
                    continue
            else:
                raise FileExistsError(errno.EEXIST, "no temporary name is free", os.path.join(self.path, *parts))
            mine = os.path.join(self.path, *(parts[:-1] + [tmp]))
            IN_PROGRESS.add(mine)
            keep = os.dup(fd)
            try:
                with os.fdopen(fd, "wb") as f:
                    for b in chunks:
                        f.write(b)
                    if before_rename is not None:
                        f.write(before_rename())         # what the caller adds last (it may refuse: no file is left)
                    os.fchmod(f.fileno(), mode)
                    if sync:
                        f.flush()
                        os.fsync(f.fileno())
                os.replace(tmp, parts[-1], src_dir_fd=dfd, dst_dir_fd=dfd)
                if sync:
                    try:
                        os.fsync(dfd)
                    except OSError:
                        pass
                return os.fstat(keep)
            except BaseException:
                try:
                    os.unlink(tmp, dir_fd=dfd)
                except OSError:
                    pass
                raise
            finally:
                IN_PROGRESS.discard(mine)
                os.close(keep)
        finally:
            os.close(dfd)

    def remove_many(self, folder, names, threads=8):
        """Remove the regular files `names` of the root's folder `folder`, that folder opened once and each name
        unlinked by its descriptor (nothing followed; Unsafe, before any is removed, for a name that is not a regular
        file; a name not there is passed over), several at a time: a file system that takes a few milliseconds per
        unlink takes tens of thousands of them in seconds, not minutes. Returns how many it removed."""
        parts = split(folder)
        dfd = self._dir(parts)
        if dfd is None:
            return 0
        try:
            todo = []
            for name in names:
                st = self._lstat(name, dfd)
                if st is None:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    raise self._unsafe(folder + "/" + name, st.st_mode)
                todo.append(name)

            def one(name):
                try:
                    os.unlink(name, dir_fd=dfd)
                    return 1
                except FileNotFoundError:
                    return 0
            if len(todo) > 64 and threads > 1:
                from concurrent.futures import ThreadPoolExecutor
                with ThreadPoolExecutor(threads) as ex:
                    n = sum(ex.map(one, todo, chunksize=256))
            else:
                n = sum(one(x) for x in todo)
            try:
                os.fsync(dfd)
            except OSError:
                pass
            return n
        finally:
            os.close(dfd)

    def rename(self, src, dst):
        """Rename the regular file src to dst, both in one folder of the root (by its descriptor)."""
        sp, dp = split(src), split(dst)
        if sp[:-1] != dp[:-1]:
            raise ValueError("a rename stays in one folder")
        dfd = self._dir(sp[:-1])
        if dfd is None:
            raise FileNotFoundError(errno.ENOENT, "not there", os.path.join(self.path, *sp))
        try:
            st = self._lstat(sp[-1], dfd)
            if st is None or not stat.S_ISREG(st.st_mode):
                raise self._unsafe(src, st.st_mode if st else stat.S_IFLNK)
            dt = self._lstat(dp[-1], dfd)
            if dt is not None and not stat.S_ISREG(dt.st_mode):
                raise self._unsafe(dst, dt.st_mode)
            os.replace(sp[-1], dp[-1], src_dir_fd=dfd, dst_dir_fd=dfd)
        finally:
            os.close(dfd)

    def open_lock(self, rel):
        """A descriptor of the regular file at rel, made if it is not there, opened for reading and appending (a
        lock file, for flock). The caller closes it."""
        parts = split(rel)
        dfd = self._dir(parts[:-1], create=True)
        try:
            return self._open_file(dfd, parts[-1], rel, os.O_RDWR | os.O_CREAT | os.O_APPEND)
        finally:
            os.close(dfd)


def output_root(path):
    """(Root of the folder a file at path goes in, its name): the folder is the one the user named, opened as it
    is; the file itself is reached from it, never through a link."""
    full = os.path.abspath(path)
    folder, name = os.path.split(full)
    return Root(folder or os.sep, "folder"), name


def write_output(path, data, mode=0o644, replace=False):
    """Write a command's output file at path (an export, a key, an approval, a report): made in the folder the user
    named, by its descriptor, never through a link at path; never over a file unless replace is given, and then
    never over anything but a regular file with one name (a hard link is refused). Every error names path."""
    root, name = output_root(path)
    try:
        root.write(name, data, mode, new=not replace, one_name=True)
    except Unsafe as e:
        raise OSError(errno.EEXIST if not replace else errno.EINVAL, "%s is %s, and no command writes through or "
                      "over one" % (path, e.what), path) from None
    except OSError as e:
        raise type(e)(e.errno, e.strerror, path) from None


def read_input(path):
    """The bytes of a file the user named as an input (an export, a key file, a JSON file, a pin, a request): the
    path is the user's own, so a link they gave is followed, but what it names is opened with O_NONBLOCK and checked
    with fstat before a byte is read: a FIFO, a socket or a device is refused at once (OSError, exit 2), so no
    command blocks on one."""
    try:
        fd = os.open(path, os.O_RDONLY | NONBLOCK | CLOEXEC)
    except OSError as e:
        if e.errno == errno.ENXIO:                 # a socket
            raise OSError(errno.EINVAL, "it is not a regular file (a socket, say): a command reads regular files "
                                        "only", path) from None
        raise
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            raise IsADirectoryError(errno.EISDIR, "it is a folder, not a file", path)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "it is %s, not a regular file: a command reads regular files only"
                          % describe(st.st_mode)[0], path)
        os.set_blocking(fd, True)
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as f:
        return f.read()
