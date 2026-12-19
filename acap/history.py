"""Committed scan states and the exact revision range each state published."""
from hashlib import sha256
import json
import secrets


SCHEMA = """
CREATE TABLE identity(id TEXT PRIMARY KEY NOT NULL, origin TEXT);
CREATE TABLE commits(
    id INTEGER PRIMARY KEY, through_revision INTEGER NOT NULL,
    header TEXT NOT NULL, size INTEGER NOT NULL, digest TEXT NOT NULL
);
"""


def encode(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False)


def identify(db, replica=None):
    db.execute("INSERT INTO identity VALUES(?,?)", replica or (secrets.token_hex(16), None))


def head(db, archive_id):
    return db.execute("""
        SELECT id, through_revision, digest FROM commits ORDER BY id DESC LIMIT 1
    """).fetchone() or (0, 0, archive_id)


def lines(db, header, after, through):
    yield header.encode("ascii") + b"\n"
    for row in db.execute("""
        SELECT id,scan,source,session_id,item_id,ordinal,slot,kind,rev,seq,data
        FROM revisions WHERE id>? AND id<=? ORDER BY id
    """, (after, through)):
        yield encode(row).encode("ascii") + b"\n"


def record(db, scan, through=None):
    # Freeze the receipt in the same transaction as the rows. In particular
    # the final commit can change only 'finished', with no new revision.
    archive_id, = db.execute("SELECT id FROM identity").fetchone()
    if through is None:
        through, = db.execute("SELECT coalesce(max(id),0) FROM revisions").fetchone()
    position, after, previous = head(db, archive_id)
    receipt = db.execute("""
        SELECT id,source,location,started,finished,checked,saved,counts FROM scans WHERE id=?
    """, (scan,)).fetchone()
    header = encode([position + 1, previous, receipt])
    digest = sha256()
    size = 0
    for line in lines(db, header, after, through):
        digest.update(line)
        size += len(line)
    db.execute("INSERT INTO commits VALUES(?,?,?,?,?)",
               (position + 1, through, header, size, digest.hexdigest()))


def upgrade(db):
    """V1 retained the last receipt of each scan, not intermediate progress."""
    with db:
        db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
        identify(db)
        through = 0
        for scan, saved in db.execute("SELECT id,saved FROM scans ORDER BY id"):
            if db.execute("""
                SELECT 1 FROM revisions WHERE id>? AND id<=? AND scan!=? LIMIT 1
            """, (through, through + saved, scan)).fetchone():
                raise ValueError("archive revisions disagree with scan order")
            through += saved
            record(db, scan, through)
        if through != db.execute("SELECT count(*) FROM revisions").fetchone()[0]:
            raise ValueError("archive progress disagrees with revisions; check the original archive")
        db.execute("PRAGMA user_version = 2")
