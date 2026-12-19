"""Send one fixed prefix. The receiver's durable head is the resume cursor."""
from contextlib import closing
from http.client import HTTPConnection
from ipaddress import IPv4Address, IPv4Network
import json
import sqlite3

from .. import archive, history, private


def address(host, port):
    if not isinstance(host, str) or not (host == "127.0.0.1" or
                                         IPv4Address(host) in IPv4Network("100.64.0.0/10")):
        raise ValueError("use a Tailscale IPv4 address or 127.0.0.1")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("set a port between 1 and 65535")
    return host, port


def request(endpoint, path, token, body=None, size=None, digest=None):
    headers = {"Authorization": "Bearer " + token}
    if body is not None:
        headers.update({"Content-Type": "application/x-ndjson", "Content-Length": str(size),
                        "ACap-Digest": digest})
    with closing(HTTPConnection(*endpoint, timeout=60)) as client:
        client.request("GET" if body is None else "POST", path, body, headers)
        response = client.getresponse()
        if response.status == 403:
            raise ValueError("receiver refused the peer; check its address and token")
        if response.status == 409:
            raise ValueError("archive histories disagree; compare snapshots before retrying")
        if response.status != 200:
            raise ValueError(f"delivery failed (HTTP {response.status}); check receiver and retry acap sync")
        result = json.loads(response.read(4096))
        if (not isinstance(result, dict) or type(result.get("commit")) is not int
                or type(result.get("revision")) is not int):
            raise ValueError("invalid delivery receipt; check the receiver")
        return result


def send(directory, endpoint, token):
    file = private.database(directory, create=False)
    with closing(sqlite3.connect(file.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        if archive.check_format(db) != 2:
            raise ValueError("run capture once to upgrade this archive before syncing")
        archive_id, origin = db.execute("SELECT id,origin FROM identity").fetchone()
        if origin is not None:
            raise ValueError("run acap sync on the original machine, not a received archive")
        stop, last, digest = history.head(db, archive_id)
        if not stop:
            raise ValueError("empty archive; run capture first")
        path = "/v1/archives/" + archive_id
        remote = request(endpoint, path, token)
        start = remote["commit"]
        if not 0 <= start <= stop:
            raise ValueError("receiver is ahead or returned an invalid cursor; check for a restored archive")
        after, previous = 0, archive_id
        if start:
            after, previous = db.execute(
                "SELECT through_revision,digest FROM commits WHERE id=?", (start,)
            ).fetchone()
        if remote != {"commit": start, "revision": after, "digest": previous}:
            raise ValueError("archive histories disagree; compare snapshots before retrying")
        sent = last - after
        # Each commit is immutable. Don't pin the WAL across the whole upload.
        for position in range(start + 1, stop + 1):
            through, header, size, expected = db.execute("""
                SELECT through_revision,header,size,digest FROM commits WHERE id=?
            """, (position,)).fetchone()
            body = history.lines(db, header, after, through)
            remote = request(endpoint, path, token, body, size, expected)
            if remote != {"commit": position, "revision": through, "digest": expected}:
                raise ValueError("unexpected delivery receipt; check receiver and retry acap sync")
            after = through
        return {"archive_id": archive_id, "commits_sent": stop - start, "revisions_sent": sent,
                "commit": stop, "revision": last, "digest": digest}
