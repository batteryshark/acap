"""Windows filesystem operations for local archives and harness stores."""
from contextlib import contextmanager
import msvcrt
import os
import stat

import pywintypes
import win32api
import win32con as con
import win32file as files
import win32security as security


def process_owners():
    # An elevated token can assign its default group as the owner of files
    # created by SQLite or the harness, even with a user-only access list.
    token = security.OpenProcessToken(win32api.GetCurrentProcess(), con.TOKEN_QUERY)
    user, _ = security.GetTokenInformation(token, security.TokenUser)
    return user, security.GetTokenInformation(token, security.TokenOwner)


USER, DEFAULT_OWNER = process_owners()
SYSTEM = security.ConvertStringSidToSid("S-1-5-18")
OWNER = security.OWNER_SECURITY_INFORMATION
INHERIT = con.OBJECT_INHERIT_ACE | con.CONTAINER_INHERIT_ACE
SHARE = con.FILE_SHARE_READ | con.FILE_SHARE_WRITE | con.FILE_SHARE_DELETE


def attributes():
    # Protected DACL: don't inherit grants from the parent. SQLite's own
    # journals and WAL files inherit the user's grant on the new directory.
    sid = security.ConvertSidToStringSid(USER)
    attrs = pywintypes.SECURITY_ATTRIBUTES()
    attrs.SECURITY_DESCRIPTOR = security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        f"O:{sid}D:P(A;OICI;FA;;;{sid})", 1)
    return attrs


def check_access(path, *, directory=False):
    try:
        sd = security.GetNamedSecurityInfo(str(path), security.SE_FILE_OBJECT,
                                           OWNER | security.DACL_SECURITY_INFORMATION)
    except pywintypes.error as exc:
        raise OSError(f"cannot check permissions: {path}") from exc
    acl = sd.GetSecurityDescriptorDacl()
    owner = sd.GetSecurityDescriptorOwner()
    if acl is None or (owner != USER and (directory or owner != DEFAULT_OWNER)):
        raise ValueError(f"expected your own private path: {path}")
    granted = False
    for i in range(acl.GetAceCount()):
        (kind, flags), _, sid = acl.GetAce(i)
        if kind != security.ACCESS_ALLOWED_ACE_TYPE or sid not in (USER, SYSTEM):
            raise ValueError(f"unsafe destination ACL: {path}")
        if sid == USER and (not directory or flags & INHERIT == INHERIT):
            granted = True
    if not granted:
        raise ValueError(f"expected private user permissions inherited by new files: {path}")


def directory(path, create):
    if len(path.drive) != 2 or files.GetDriveType(path.anchor) != con.DRIVE_FIXED:
        raise ValueError("use a local drive for the archive")
    try:
        if not win32api.GetVolumeInformation(path.anchor)[3] & con.FILE_PERSISTENT_ACLS:
            raise ValueError("use a volume with persistent access controls, such as NTFS")
        for part in (*reversed(path.parents), path):
            try:
                info = part.lstat()
            except FileNotFoundError:
                if not create:
                    raise
                files.CreateDirectory(str(part), attributes())
                info = part.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_file_attributes & con.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError(f"expected a directory, not a link or junction: {part}")
        check_access(path, directory=True)
    except pywintypes.error as exc:
        raise OSError(f"cannot prepare private directory: {path}") from exc


@contextmanager
def exclusive(directory):
    # Windows closes and removes this file even if the writer is killed.
    try:
        lock = files.CreateFile(str(directory / ".acap.lock"), con.GENERIC_WRITE, 0,
                                None, con.CREATE_NEW, con.FILE_FLAG_DELETE_ON_CLOSE, None)
    except pywintypes.error as exc:
        if exc.winerror in (32, 80, 183):
            raise ValueError("another writer is already running; retry after it finishes") from None
        raise OSError("cannot lock the archive directory") from exc
    try:
        yield
    finally:
        lock.Close()


def new_file(path):
    try:
        files.CreateFile(str(path), con.GENERIC_WRITE, 0, attributes(),
                         con.CREATE_NEW, con.FILE_ATTRIBUTE_NORMAL, None).Close()
    except pywintypes.error as exc:
        if exc.winerror in (80, 183):
            raise FileExistsError(str(path)) from exc
        raise OSError(f"cannot create private file: {path}") from exc
    check_access(path)


def link_count(path):
    # SQLite can hold -shm without read sharing. Python's stat fallback then
    # reports zero links. A metadata-only handle still gets the actual count.
    try:
        handle = files.CreateFile(str(path), 0, SHARE, None, con.OPEN_EXISTING,
                                  files.FILE_FLAG_OPEN_REPARSE_POINT, None)
        try:
            return files.GetFileInformationByHandle(handle)[7]
        finally:
            handle.Close()
    except pywintypes.error as exc:
        raise OSError("cannot verify file link count") from exc


def publish(source, target):
    try:
        files.MoveFileEx(str(source), str(target), files.MOVEFILE_WRITE_THROUGH)
    except pywintypes.error as exc:
        raise OSError(f"cannot publish snapshot: {target}") from exc


def open_source(path, *, sidecar):
    # Keep the same handle for checking and reading. Live transcripts can
    # still be appended to or rotated by the application.
    try:
        handle = files.CreateFile(str(path), con.GENERIC_READ, SHARE, None, con.OPEN_EXISTING,
                                  files.FILE_FLAG_OPEN_REPARSE_POINT, None)
        if files.GetFileInformationByHandle(handle)[0] & con.FILE_ATTRIBUTE_REPARSE_POINT:
            raise OSError("unexpected link in source store")
        if sidecar:
            sd = security.GetSecurityInfo(handle, security.SE_FILE_OBJECT, OWNER)
            if sd.GetSecurityDescriptorOwner() not in (USER, DEFAULT_OWNER):
                raise ValueError("unsafe sidecar owner")
        return msvcrt.open_osfhandle(handle.Detach(), os.O_RDONLY | os.O_BINARY)
    except pywintypes.error as exc:
        raise OSError("cannot open source file") from exc
