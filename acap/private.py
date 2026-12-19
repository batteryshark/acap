"""Destination checks before SQLite opens the archive by name."""

import errno
import os
import stat
import sys
from pathlib import Path

if os.name == "nt":
    from . import windows


def _mac_access(path: Path) -> None:
    """Mode bits alone don't bound access on macOS."""
    import ctypes as c
    import struct

    libc = c.CDLL(None, use_errno=True)
    name = os.fsencode(path)
    # Darwin statvfs omits MNT_IGNORE_OWNERSHIP. Ask getattrlist(2) for
    # ATTR_VOL_INFO | ATTR_VOL_MOUNTFLAGS (sys/attr.h, sys/mount.h).
    attrs = struct.pack("=HH5I", 5, 0, 0, 0x80000000 | 0x4000, 0, 0, 0)
    result = (c.c_uint32 * 2)()
    nofollow = c.c_ulong(1)  # FSOPT_NOFOLLOW
    if libc.getattrlist(name, attrs, result, c.c_size_t(c.sizeof(result)), nofollow):
        raise ValueError(f"cannot check destination volume: {path}")
    length, flags = result
    local, ignore_ownership = 0x1000, 0x200000
    if length != c.sizeof(result) or not flags & local or flags & ignore_ownership:
        raise ValueError(f"expected a local volume enforcing ownership: {path}")

    # Darwin sys/acl.h. A home directory often denies deletion to everyone.
    # Only deny entries are safe, including for inheritance by new sidecars.
    acl_type_extended, acl_extended_deny = 0x100, 2
    libc.acl_get_link_np.restype = c.c_void_p
    c.set_errno(0)
    acl = c.c_void_p(libc.acl_get_link_np(name, acl_type_extended))
    if not acl:
        if c.get_errno() == errno.ENOENT:
            path.lstat()  # ENOENT means no ACL or no such path.
            return
        raise ValueError(f"cannot check destination ACL: {path}")
    try:
        entry, tag = c.c_void_p(), c.c_int()
        # Unlike Linux, Darwin returns 0 on success, -1/EINVAL at end.
        which = 0  # ACL_FIRST_ENTRY
        while libc.acl_get_entry(acl, which, c.byref(entry)) == 0:
            if libc.acl_get_tag_type(entry, c.byref(tag)) or tag.value != acl_extended_deny:
                raise ValueError(f"unsafe destination ACL: {path}")
            which = -1  # ACL_NEXT_ENTRY
        if c.get_errno() != errno.EINVAL or libc.acl_valid(acl):
            raise ValueError(f"cannot read destination ACL: {path}")
    finally:
        libc.acl_free(acl)


def _no_default_acl(path: Path) -> None:
    if sys.platform == "darwin":
        return  # _mac_access checks grants on every ancestor before descent.
    # A default ACL replaces the umask when SQLite creates sidecars.
    try:
        os.getxattr(path, "system.posix_acl_default", follow_symlinks=False)
    except OSError as exc:
        if exc.errno not in (errno.ENODATA, errno.ENOTSUP):
            raise
    else:
        raise ValueError(f"default ACL on destination directory: {path}")


def _directory(path: Path, *, create: bool) -> None:
    path = path.absolute()
    if ".." in path.parts:
        raise ValueError(f"destination must not contain '..': {path}")
    if os.name == "nt":
        return windows.directory(path, create)

    # SQLite reopens paths. Check from the root so another user cannot
    # replace a checked component. Sticky parents protect trusted children.
    uid = os.geteuid()
    for part in (*reversed(path.parents), path):
        try:
            info = part.lstat()
        except FileNotFoundError:
            if not create:
                raise
            _no_default_acl(part.parent)
            part.mkdir(mode=0o700)
            # A durable file needs a durable path back to it after a restart.
            parent = os.open(part.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
            info = part.lstat()

        if not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"expected a directory, not a link or file: {part}")
        mode = stat.S_IMODE(info.st_mode)
        if part == path:
            if info.st_uid != uid or mode != 0o700:
                raise ValueError(f"expected own directory with mode 0700: {part}")
            _no_default_acl(part)
        elif info.st_uid not in (0, uid) or (mode & 0o022 and not mode & stat.S_ISVTX):
            raise ValueError(f"unsafe destination ancestor: {part}")
        if sys.platform == "darwin":
            _mac_access(part)


def directory(path: Path) -> None:
    _directory(path, create=True)


def new_file(path: Path) -> None:
    """Reserve a fresh file in an already checked directory."""
    if os.name == "nt":
        return windows.new_file(path)
    if sys.platform == "darwin":
        _directory(path.parent, create=False)  # Also covers snapshot staging.
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    if sys.platform == "darwin" and not _private_file_exists(path):
        raise FileNotFoundError(errno.ENOENT, "reserved file missing", str(path))


def single_file(path: Path, info=None) -> bool:
    if info is None:
        info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        return False
    if os.name == "nt":
        if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return False
        if not info.st_nlink:
            return windows.link_count(path) == 1
    return info.st_nlink == 1


def _private_file_exists(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not single_file(path, info):
        raise ValueError(f"expected a regular file with one link: {path}")
    if os.name == "nt":
        windows.check_access(path)
        return True
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError(f"expected own file with mode 0600: {path}")
    if sys.platform == "darwin":
        _mac_access(path)
    return True


def database(directory: Path, *, create: bool) -> Path:
    _directory(directory, create=create)
    path = directory / "archive.sqlite"
    exists = _private_file_exists(path)
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = path.with_name(path.name + suffix)
        if _private_file_exists(sidecar) and not exists:
            raise ValueError(f"SQLite sidecar without an archive: {sidecar}")
    if not exists:
        if not create:
            raise FileNotFoundError(errno.ENOENT, "archive not found", str(path))
        new_file(path)
    return path


def token(path: Path) -> str:
    """One independently provisioned shared secret per sending device."""
    _directory(path.parent, create=False)
    if not _private_file_exists(path):
        raise ValueError("missing delivery token file")
    with path.open("rb") as file:
        value = file.read(67).removesuffix(b"\n").removesuffix(b"\r")
    if len(value) != 64 or any(c not in b"0123456789abcdef" for c in value):
        raise ValueError("expected a private token file containing 64 lowercase hex digits")
    return value.decode("ascii")
