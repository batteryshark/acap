import ctypes
import errno
import os
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from acap import private
from tests import alias


class PrivateTests(unittest.TestCase):
    def setUp(self):
        # macOS commonly provides a TMPDIR below the /var symlink.
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.dest = self.root / "archive"
        self.db = self.dest / "archive.sqlite"
        self.addCleanup(os.umask, os.umask(0o077))

    def test_open_requires_existing_archive_and_create_preserves_it(self):
        with self.assertRaises(FileNotFoundError):
            private.database(self.dest, create=False)
        self.assertFalse(self.dest.exists())
        private.directory(self.dest)
        with self.assertRaises(FileNotFoundError):
            private.database(self.dest, create=False)
        self.assertEqual(private.database(self.dest, create=True), self.db)
        self.assertEqual(self.db.read_bytes(), b"")
        self.db.write_bytes(b"existing")
        for create in (True, False):
            self.assertEqual(private.database(self.dest, create=create), self.db)
            self.assertEqual(self.db.read_bytes(), b"existing")

    def test_snapshot_reservation_is_private_and_exclusive(self):
        os.umask(0)
        staging = self.dest / "snapshot" / "stage"
        private.directory(staging.parent)
        private.new_file(staging)
        if os.name == "nt":
            private.windows.check_access(staging)
        else:
            for path in (self.dest, staging.parent):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(staging.stat().st_mode), 0o600)
        staging.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            private.new_file(staging)
        self.assertEqual(staging.read_bytes(), b"keep")

    def test_live_sqlite_sidecars(self):
        path = private.database(self.dest, create=True)
        with closing(sqlite3.connect(path)) as db:
            db.execute("PRAGMA temp_store=MEMORY")
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("CREATE TABLE t(n)")
            db.execute("BEGIN")
            db.execute("INSERT INTO t VALUES(1)")
            journal = Path(f"{path}-journal")
            self.assertTrue(journal.exists())
            private.database(self.dest, create=False)
            db.commit()
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("INSERT INTO t VALUES(2)")
            db.commit()
            for suffix in ("", "-wal", "-shm"):
                self.assertTrue(Path(f"{path}{suffix}").exists())
            private.database(self.dest, create=False)

    def test_rejects_unsafe_files_without_repair(self):
        other = self.root / "other"
        other.write_bytes(b"keep")
        for suffix in ("", "-journal", "-wal", "-shm"):
            path = Path(f"{self.db}{suffix}")
            with self.subTest(path=path):
                private.database(self.dest, create=True)
                path.touch()
                if os.name == "nt":
                    import win32security as security
                    sd = security.ConvertStringSecurityDescriptorToSecurityDescriptor("D:P(A;;FA;;;WD)", 1)
                    security.SetFileSecurity(str(path), security.DACL_SECURITY_INFORMATION, sd)
                    with self.assertRaisesRegex(ValueError, "ACL"):
                        private.database(self.dest, create=True)
                else:
                    path.chmod(0o640)
                    with self.assertRaisesRegex(ValueError, "0600"):
                        private.database(self.dest, create=True)
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
                path.unlink()
                path.hardlink_to(other)
                with self.assertRaises(ValueError):
                    private.database(self.dest, create=False)
                path.unlink()
                if os.name == "nt":
                    continue
                path.symlink_to(self.root / "missing")
                with self.assertRaises(ValueError):
                    private.database(self.dest, create=True)
                path.unlink()
                os.mkfifo(path)
                with self.assertRaises(ValueError):
                    private.database(self.dest, create=False)
                path.unlink()
        self.assertEqual(other.read_bytes(), b"keep")

    def test_no_creation_beside_orphaned_wal(self):
        private.directory(self.dest)
        Path(f"{self.db}-wal").touch()
        with self.assertRaisesRegex(ValueError, "sidecar"):
            private.database(self.dest, create=True)
        self.assertFalse(self.db.exists())

    @unittest.skipIf(os.name == "nt", "POSIX ownership")
    def test_directory_owner_and_permissions(self):
        private.directory(self.dest)
        with patch("os.geteuid", return_value=os.geteuid() + 1):
            with self.assertRaises(ValueError):
                private.directory(self.root)
        self.dest.chmod(0o750)
        with self.assertRaisesRegex(ValueError, "0700"):
            private.database(self.dest, create=True)
        self.assertFalse(self.db.exists())

    @unittest.skipUnless(os.name == "nt", "Windows ACLs")
    def test_windows_broad_folder_grant_blocks_creation(self):
        import win32security as security
        private.directory(self.dest)
        sd = security.ConvertStringSecurityDescriptorToSecurityDescriptor("D:P(A;OICI;FA;;;WD)", 1)
        security.SetFileSecurity(str(self.dest), security.DACL_SECURITY_INFORMATION, sd)
        with self.assertRaisesRegex(ValueError, "ACL"):
            private.database(self.dest, create=True)
        self.assertFalse(self.db.exists())

    def test_no_creation_through_replaceable_ancestor_or_symlink(self):
        self.dest.mkdir()
        link = self.root / "alias"
        alias(link, self.dest)
        for path in (link, link / "child", link / ".." / "child"):
            with self.assertRaises(ValueError):
                private.directory(path)
        if os.name == "nt":
            self.assertFalse((self.dest / "child").exists())
            return
        self.dest.chmod(0o770)
        with self.assertRaisesRegex(ValueError, "ancestor"):
            private.directory(self.dest / "child")
        self.assertFalse((self.dest / "child").exists())

    @unittest.skipUnless(sys.platform == "linux", "Linux POSIX ACLs")
    def test_inherited_default_acl(self):
        # Linux POSIX ACL xattr v2: owner, group, other, all rwx.
        acl = struct.pack("<I", 2) + b"".join(
            struct.pack("<HHI", tag, 7, 0xFFFFFFFF) for tag in (1, 4, 32)
        )
        try:
            os.setxattr(self.root, "system.posix_acl_default", acl)
        except OSError as exc:
            if exc.errno == errno.ENOTSUP:
                self.skipTest("filesystem does not support POSIX ACLs")
            raise
        with self.assertRaisesRegex(ValueError, "default ACL"):
            private.directory(self.dest)
        self.dest.mkdir(mode=0o700, exist_ok=True)
        with self.assertRaisesRegex(ValueError, "default ACL"):
            private.database(self.dest, create=True)
        self.assertFalse(self.db.exists())

    @unittest.skipUnless(sys.platform == "darwin", "requires native macOS ACLs")
    def test_native_mac_acl(self):
        subprocess.run(["/bin/chmod", "+a", "everyone deny delete", self.root], check=True)
        self.addCleanup(subprocess.run, ["/bin/chmod", "-N", self.root], check=True)
        private.database(self.dest, create=True)
        subprocess.run(["/bin/chmod", "+a", "everyone allow read", self.db], check=True)
        with self.assertRaisesRegex(ValueError, "ACL"):
            private.database(self.dest, create=False)

    @unittest.skipIf(os.name == "nt", "POSIX ownership")
    def test_mac_access_checks_before_creation_and_reopen(self):
        # Simulate Darwin's libc return conventions, not APFS or its ABI.
        libc = self.enterContext(patch("ctypes.CDLL")).return_value
        self.enterContext(patch("sys.platform", "darwin"))
        self.addCleanup(ctypes.set_errno, ctypes.get_errno())
        flags = 0x1000  # MNT_LOCAL

        def volume(name, attrs, result, size, options):
            result[:] = (8, flags)
            return 0

        def acl(name, kind):
            if os.fsdecode(name) == str(suspect):
                ctypes.set_errno(error)
                return None if error else 1
            ctypes.set_errno(errno.ENOENT)
            return None

        libc.getattrlist.side_effect = volume
        libc.acl_get_link_np.side_effect = acl
        suspect = self.root
        for error in (errno.EACCES, errno.ENOTSUP):
            with self.assertRaisesRegex(ValueError, "ACL"):
                private.database(self.dest, create=True)
            self.assertFalse(self.dest.exists())

        def entry(acl, which, out):
            if tags:
                return 0
            ctypes.set_errno(errno.EINVAL)
            return -1

        def tag(entry, out):
            ctypes.cast(out, ctypes.POINTER(ctypes.c_int))[0] = tags.pop(0)
            return 0

        error = 0
        libc.acl_get_entry.side_effect = entry
        libc.acl_get_tag_type.side_effect = tag
        libc.acl_valid.return_value = 0
        for tags in ([0], [2, 1]):  # Unknown entry, then a grant after a denial.
            with self.assertRaisesRegex(ValueError, "ACL"):
                private.database(self.dest, create=True)
            self.assertFalse(self.dest.exists())
        tags = [2]
        private.directory(self.dest)
        self.assertEqual(libc.acl_free.call_count, 3)

        suspect = self.dest
        error = errno.EACCES
        with self.assertRaisesRegex(ValueError, "ACL"):
            private.database(self.dest, create=True)
        self.assertFalse(self.db.exists())
        for suffix in ("", "-wal", "-shm", "-journal"):
            suspect = Path(f"{self.db}{suffix}")
            suspect.touch(mode=0o600)
            with self.assertRaisesRegex(ValueError, "ACL"):
                private.database(self.dest, create=False)

        flags |= 0x200000  # MNT_IGNORE_OWNERSHIP
        with self.assertRaisesRegex(ValueError, "ownership"):
            private.database(self.dest, create=False)
