from collections import Counter
from contextlib import closing
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from acap import archive, private


def messages(n):
    for seq in range(n):
        yield archive.Event("lead", str(seq), -1, "message", seq, {"text": "x" * 4096})


def interrupt(store):
    def interrupted():
        for event in messages(25):
            if event.seq == 18:
                if os.name == "nt":
                    os._exit(99)
                os.kill(os.getpid(), signal.SIGKILL)
            yield event

    with archive.writer(Path(store)) as db:
        db.execute("PRAGMA cache_size=4")
        archive.capture(db, "fixture", interrupted(), Counter(), location="test", batch_size=5)


class Recovery(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.store = self.home / "store"

    def test_killed_writer(self):
        child = subprocess.run([sys.executable, "-B", "-c",
                                "import sys; from tests.test_archive import interrupt; interrupt(sys.argv[1])",
                                self.store])
        self.assertEqual(child.returncode, 99 if os.name == "nt" else -signal.SIGKILL)
        with archive.writer(self.store) as db:
            self.assertEqual(db.execute("SELECT saved,checked,finished FROM scans").fetchone(),
                             (15, 15, None))
            self.assertEqual(db.execute("SELECT count(*) FROM revisions").fetchone(), (15,))
            result = archive.capture(db, "fixture", messages(25), Counter(), location="test", batch_size=5)
            self.assertEqual(result["saved"], 10)
            self.assertEqual(db.execute("SELECT count(*),count(DISTINCT seq) FROM revisions").fetchone(),
                             (25, 25))

    def test_snapshot_sees_commits_in_wal_but_not_inflight_rows(self):
        target = self.home / "snapshot"

        def during_capture():
            for event in messages(10):
                if event.seq == 7:
                    receipt = archive.snapshot(self.store, target)
                    self.assertIsNone(receipt["finished"])
                    self.assertEqual(receipt["last_revision_id"], 5)
                yield event

        with archive.writer(self.store) as db:
            with self.assertRaisesRegex(ValueError, "already running"):
                with archive.writer(self.store):
                    self.fail("two concurrent captures")
            archive.capture(db, "fixture", during_capture(), Counter(), location="test", batch_size=5)
            with self.assertRaisesRegex(ValueError, "already exists"):
                archive.snapshot(self.store, target)
        file = target / "archive.sqlite"
        self.assertEqual(list(target.iterdir()), [file])
        self.assertEqual(private.database(target, create=False), file)
        with closing(sqlite3.connect(file.as_uri() + "?immutable=1", uri=True)) as db:
            self.assertEqual(db.execute("SELECT count(*),max(seq) FROM revisions").fetchone(), (5, 4))
            self.assertEqual(db.execute("SELECT saved,finished FROM scans").fetchone(), (5, None))

    def test_disk_full_rolls_back_progress(self):
        with archive.writer(self.store) as db:
            pages, = db.execute("PRAGMA page_count").fetchone()
            db.execute(f"PRAGMA max_page_count={pages + 2}")
            with self.assertRaises(sqlite3.OperationalError) as error:
                archive.capture(db, "fixture", messages(10), Counter(), location="test")
            self.assertEqual(error.exception.sqlite_errorcode, sqlite3.SQLITE_FULL)
            self.assertEqual(db.execute("SELECT saved,finished FROM scans").fetchone(), (0, None))
            self.assertEqual(db.execute("SELECT count(*) FROM revisions").fetchone(), (0,))

    def test_unstorable_value_is_counted_and_the_rest_is_saved(self):
        first, last = messages(2)
        bad_name = archive.Event("", "project", -1, "memory", -1, {}, "memory:\udcff.md")
        bad_number = archive.Event("lead", "call", 0, "tool_call", 0, {"n": float("inf")})
        with archive.writer(self.store) as db:
            result = archive.capture(db, "fixture", [first, bad_name, bad_number, last],
                                     Counter(), location="test")
            self.assertEqual((result["checked"], result["saved"], result["counts"]),
                             (4, 2, {"unstorable": 2}))
            self.assertIsNotNone(db.execute("SELECT finished FROM scans").fetchone()[0])
