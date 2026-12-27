"""The archive is the record. Nothing here depends on a harness schema."""
from contextlib import closing, contextmanager
from dataclasses import dataclass
import json
import os
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory

from . import history, private


class SourceChanged(ValueError):
    """The archive already holds this source's IDs from a different store."""


@dataclass(frozen=True)
class Event:
    session_id: str
    item_id: str
    ordinal: int
    kind: str
    seq: int
    data: dict
    slot: str = ""


SCHEMA = """
BEGIN IMMEDIATE;
CREATE TABLE scans(
    id INTEGER PRIMARY KEY, source TEXT NOT NULL, location TEXT NOT NULL,
    started TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, finished TEXT,
    checked INTEGER NOT NULL DEFAULT 0, saved INTEGER NOT NULL DEFAULT 0,
    counts TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE revisions(
    id INTEGER PRIMARY KEY, scan INTEGER NOT NULL REFERENCES scans,
    source TEXT NOT NULL, session_id TEXT NOT NULL, item_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL, slot TEXT NOT NULL, kind TEXT NOT NULL, rev INTEGER NOT NULL,
    seq INTEGER NOT NULL, data TEXT NOT NULL,
    UNIQUE(source, session_id, item_id, ordinal, slot, rev)
);
CREATE INDEX sessions ON revisions(source,session_id) WHERE kind='session';
CREATE VIEW latest AS
    SELECT r.* FROM revisions r WHERE NOT EXISTS (
        SELECT 1 FROM revisions n
        WHERE (n.source,n.session_id,n.item_id,n.ordinal,n.slot)
            = (r.source,r.session_id,r.item_id,r.ordinal,r.slot)
          AND n.rev > r.rev
    );
PRAGMA application_id = 0x41434150;
""" + history.SCHEMA + """
PRAGMA user_version = 2;
"""


def initialize(db, replica=None):
    # Never publish an empty replica with a temporary local identity.
    with db:
        db.executescript(SCHEMA)
        history.identify(db, replica)


def check_format(db):
    version, = db.execute("PRAGMA user_version").fetchone()
    if (db.execute("PRAGMA application_id").fetchone() != (0x41434150,)
            or version not in (1, 2)):
        raise ValueError("unrecognized archive; check the directory and ACap version")
    return version


@contextmanager
def exclusive(directory):
    private.directory(directory)
    if os.name == "nt":
        with private.windows.exclusive(directory):
            yield None
        return
    import fcntl

    lock = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("another writer is already running; retry after it finishes") from None
        yield lock
    finally:
        os.close(lock)


@contextmanager
def writer(directory, *, replica=None):
    # One scan at a time, even between commits. SQLite readers can still snapshot.
    with exclusive(directory) as lock:
        path = private.database(directory, create=True)
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA temp_store=MEMORY")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            if db.execute("PRAGMA page_count").fetchone() == (0,):
                initialize(db, replica)
                if lock is not None:
                    os.fsync(lock)
            if replica:
                if check_format(db) != 2 or db.execute("SELECT id,origin FROM identity").fetchone() != replica:
                    raise ValueError("destination is not this machine's replica")
            elif check_format(db) == 1:
                history.upgrade(db)
            elif db.execute("SELECT origin FROM identity").fetchone() != (None,):
                raise ValueError("cannot capture into a received archive")
            if db.execute("PRAGMA journal_mode=WAL").fetchone() != ("wal",):
                raise ValueError("archive needs a local filesystem supporting SQLite WAL")
            yield db


def append(db, scan, source, event):
    key = (source, event.session_id, event.item_id, event.ordinal, event.slot)
    last = db.execute("""
        SELECT rev, kind, seq, data FROM revisions
        WHERE source=? AND session_id=? AND item_id=? AND ordinal=? AND slot=?
        ORDER BY rev DESC LIMIT 1
    """, key).fetchone()
    data = json.dumps(event.data, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if last and last[1:] == (event.kind, event.seq, data):
        return False
    # Compare only with the latest: A → B → A is three observations.
    rev = last[0] + 1 if last else 1
    db.execute("""
        INSERT INTO revisions(scan,source,session_id,item_id,ordinal,slot,kind,rev,seq,data)
        VALUES(?,?,?,?,?,?,?,?,?,?)
    """, (scan, *key, event.kind, rev, event.seq, data))
    return True


def check_location(db, source, location):
    original = db.execute("""
        SELECT location FROM scans WHERE source=? AND (finished IS NOT NULL OR saved>0) LIMIT 1
    """, (source,)).fetchone()
    if original and original[0] != location:
        raise SourceChanged("source path changed; use the original source or a separate archive")


def capture(db, source, events, counts, *, location, batch_size=512):
    check_location(db, source, location)
    with db:
        scan = db.execute("INSERT INTO scans(source,location) VALUES(?,?)", (source, location)).lastrowid
        history.record(db, scan)
    checked = saved = 0

    def commit(finished):
        db.execute("""
            UPDATE scans SET checked=?, saved=?, counts=?,
                finished=CASE WHEN ? THEN CURRENT_TIMESTAMP END WHERE id=?
        """, (checked, saved, json.dumps(counts, sort_keys=True), finished, scan))
        history.record(db, scan)
        db.commit()

    with db:
        for event in events:
            checked += 1
            try:
                changed = append(db, scan, source, event)
            except ValueError:  # Text or a number that SQLite or JSON cannot hold.
                counts["unstorable"] += 1
                continue
            if changed:
                saved += 1
                if saved % batch_size == 0:
                    commit(False)
        commit(True)
    return {"scan": scan, "checked": checked, "saved": saved, "counts": dict(counts)}


def boundary(db):
    row = db.execute("""
        SELECT id, checked, saved, finished, (SELECT max(id) FROM revisions)
        FROM scans ORDER BY id DESC LIMIT 1
    """).fetchone()
    if row and check_format(db) == 2:
        identity = db.execute("SELECT id,origin FROM identity").fetchone()
        return (*row, identity, history.head(db, identity[0]))
    return row


def receipts(db):
    rows = db.cursor()
    rows.row_factory = sqlite3.Row
    rows.execute("""
        SELECT source, id AS scan, started, finished, checked, saved, counts
        FROM scans WHERE id IN (SELECT max(id) FROM scans GROUP BY source)
        ORDER BY source
    """)
    return [{**row, "counts": json.loads(row["counts"])} for row in rows]


def status(directory):
    path = private.database(directory, create=False)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        check_format(db)
        return receipts(db)


def snapshot(directory, destination):
    path = private.database(directory, create=False)
    target = destination / "archive.sqlite"
    with exclusive(destination) as lock, TemporaryDirectory(dir=destination) as stage:
        if any(destination.glob("archive.sqlite*")):
            raise ValueError("snapshot already exists; choose a fresh destination directory")
        copy = Path(stage) / target.name
        private.new_file(copy)
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as src:
            src.execute("BEGIN")
            check_format(src)
            expected = boundary(src)
            sources = receipts(src)
            if not expected:
                raise ValueError("empty archive; run capture first")
            with closing(sqlite3.connect(copy)) as out:
                src.backup(out, pages=512)
        # Verify just the file we will publish, without journal sidecars.
        with closing(sqlite3.connect(copy.as_uri() + "?immutable=1", uri=True)) as db:
            check_format(db)
            if (boundary(db) != expected or receipts(db) != sources
                    or db.execute("PRAGMA integrity_check").fetchone() != ("ok",)
                    or db.execute("PRAGMA foreign_key_check").fetchone()):
                raise ValueError("snapshot verification failed; keep the previous backup")
        # The destination lock excludes other ACap writers. Rename keeps link
        # count one even if interrupted immediately after publication.
        if os.name == "nt":
            private.windows.publish(copy, target)
        else:
            copy.rename(target)
            os.fsync(lock)
    return {"scan": expected[0], "finished": expected[3], "last_revision_id": expected[4],
            "sources": sources}
