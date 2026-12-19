"""Receive a single archive commit atomically, including its scan receipt."""
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import secrets
import sqlite3
import sys

from .. import archive, history, private


class Conflict(ValueError):
    """An existing position cannot be replaced or skipped."""


def require(condition):
    if not condition:
        raise ValueError("invalid archive commit")


def records(stream, size, digest):
    # A commit may contain hundreds of large tool results. Bound memory per
    # record and never read past the declared HTTP body, even after a torn row.
    while size:
        line = stream.readline(min(size, 128 * 1024 * 1024))
        require(line.endswith(b"\n"))
        digest.update(line)
        size -= len(line)
        row = json.loads(line)
        require(isinstance(row, list) and history.encode(row).encode("ascii") == line[:-1])
        yield row


def update_scan(db, receipt):
    scan, source, location, started, finished, checked, saved, counts = receipt
    require(type(scan) is int and type(checked) is int and type(saved) is int and checked >= saved >= 0)
    require(all(isinstance(v, str) and v for v in (source, location, started, counts)))
    require(finished is None or isinstance(finished, str))
    totals = json.loads(counts)
    require(isinstance(totals, dict) and all(type(n) is int and n >= 0 for n in totals.values()))
    last = db.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    if scan == (last[0] if last else 0) + 1:
        archive.check_location(db, source, location)
        db.execute("INSERT INTO scans VALUES(?,?,?,?,?,?,?,?)", receipt)
        return saved
    if (not last or tuple(receipt[:4]) != last[:4] or last[4] is not None
            or checked < last[5] or saved < last[6]):
        raise Conflict
    db.execute("UPDATE scans SET finished=?,checked=?,saved=?,counts=? WHERE id=?",
               (finished, checked, saved, counts, scan))
    return saved - last[6]


def apply(db, archive_id, stream, size, expected):
    """Caller holds the writer lock. Reply only after the transaction exits."""
    digest = sha256()
    rows = records(stream, size, digest)
    header = next(rows, None)
    require(header and len(header) == 3)
    position, previous, receipt = header
    require(type(position) is int and position > 0 and isinstance(receipt, list))
    current, through, parent = history.head(db, archive_id)
    if position <= current:
        stored = db.execute("SELECT through_revision,digest FROM commits WHERE id=?", (position,)).fetchone()
        if not stored or stored[1] != expected:
            raise Conflict
        for _ in rows:
            pass
        require(digest.hexdigest() == expected)
        return position, *stored
    if position != current + 1 or previous != parent:
        raise Conflict
    with db:
        end = through + update_scan(db, receipt)
        for row in rows:
            rid, scan, source, sid, item, ordinal, slot, kind, rev, seq, data = row
            require(all(type(v) is int for v in (rid, scan, ordinal, rev, seq)))
            require(all(isinstance(v, str) for v in (source, sid, item, slot, kind, data)))
            require(rid == through + 1 and rid <= end and [scan, source] == receipt[:2])
            require(isinstance(json.loads(data), dict))
            last, = db.execute("""
                SELECT coalesce(max(rev),0) FROM revisions
                WHERE source=? AND session_id=? AND item_id=? AND ordinal=? AND slot=?
            """, (source, sid, item, ordinal, slot)).fetchone()
            require(rev == last + 1)
            db.execute("INSERT INTO revisions VALUES(?,?,?,?,?,?,?,?,?,?,?)", row)
            through = rid
        require(through == end and digest.hexdigest() == expected)
        db.execute("INSERT INTO commits VALUES(?,?,?,?,?)",
                   (position, through, history.encode(header), size, expected))
    return position, through, expected


class Handler(BaseHTTPRequestHandler):
    timeout = 60

    def log_message(self, *args):
        pass  # Do not log request lines, paths or credentials.

    def reply(self, status, result=None):
        body = json.dumps(result).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def handle_delivery(self):
        auth = self.headers.get("Authorization", "").encode("latin1")
        origin = next((name for name, (host, token) in self.server.peers.items()
                       if host == self.client_address[0]
                       and secrets.compare_digest(auth, ("Bearer " + token).encode())), None)
        if not origin:
            return self.reply(403)
        match = re.fullmatch(r"/v1/archives/([0-9a-f]{32})", self.path)
        if not match:
            return self.reply(404)
        archive_id = match[1]
        directory = self.server.root / origin / archive_id
        try:
            if self.command == "GET":
                # Asking for the resume cursor should not create an empty
                # archive that desktop consumers might mistake for a delivery.
                try:
                    private.database(directory, create=False)
                except FileNotFoundError:
                    return self.reply(200, {"commit": 0, "revision": 0, "digest": archive_id})
            else:
                require(self.headers.get("Content-Type") == "application/x-ndjson")
                require("Transfer-Encoding" not in self.headers)
                require(len(self.headers.get_all("Content-Length", [])) == 1)
                size = int(self.headers["Content-Length"])
                expected = self.headers.get("ACap-Digest", "")
                require(0 < size <= 8 * 1024**3 and re.fullmatch("[0-9a-f]{64}", expected))
            with archive.writer(directory, replica=(archive_id, origin)) as db:
                if self.command == "POST":
                    head = apply(db, archive_id, self.rfile, size, expected)
                else:
                    head = history.head(db, archive_id)
        except (Conflict, archive.SourceChanged):
            return self.reply(409)
        except (ValueError, TypeError, OverflowError, RecursionError, sqlite3.IntegrityError):
            return self.reply(400)
        except (OSError, sqlite3.Error):
            return self.reply(503)
        self.reply(200, dict(zip(("commit", "revision", "digest"), head)))

    do_GET = do_POST = handle_delivery


class Receiver(ThreadingHTTPServer):
    def __init__(self, endpoint, root, peers):
        if not peers or any(not re.fullmatch("[a-z0-9][a-z0-9_-]{0,62}", name) for name in peers):
            raise ValueError("set [receive.peers.NAME] with a lowercase machine name")
        if len({token for _, token in peers.values()}) != len(peers):
            raise ValueError("give each sending machine a different token")
        private.directory(root)
        self.root = root
        self.peers = peers
        super().__init__(endpoint, Handler)

    def verify_request(self, request, client_address):
        return any(host == client_address[0] for host, _ in self.peers.values())

    def handle_error(self, request, client_address):
        print("acap: delivery interrupted; run acap sync on the sender to resume", file=sys.stderr, flush=True)
