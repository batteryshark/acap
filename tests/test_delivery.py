"""Two disposable machines and a real loopback receiver. No accounts or live history."""
from collections import Counter
from contextlib import closing
from http.client import RemoteDisconnected
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

from acap import archive, history, private
from acap.integrations import receiver, sender
from tests.test_capture import CLI


class Delivery(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.mac = self.root / "mac"
        self.inbox = self.root / "received"
        self.token = "a" * 64
        peers = {"mac": ("127.0.0.1", self.token), "other": ("127.0.0.1", "b" * 64)}
        self.server = receiver.Receiver(("127.0.0.1", 0), self.inbox, peers)
        self.endpoint = self.server.server_address
        self.addCleanup(self.server.server_close)
        thread = Thread(target=self.server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)

    def capture(self, text, *, source=None, extra=False):
        # A native session ID is not globally unique, even for the same reader.
        events = [archive.Event("lead", "", -1, "session", -1, {"directory": "/work"}),
                  archive.Event("lead", "item", 0, "message", 8, {"text": text})]
        if extra:
            events.append(archive.Event("child", "", -1, "session", -1, {"parent_id": "lead"}))
        with archive.writer(source or self.mac) as db:
            archive.capture(db, "opencode", events, Counter(sessions=1 + extra), location="/fixture/store")

    def send(self):
        return sender.send(self.mac, self.endpoint, self.token)

    def test_upgrade_preserves_incomplete_and_unchanged_scans(self):
        self.capture("before")
        self.capture("before")
        self.capture("after")
        with closing(sqlite3.connect(self.mac / "archive.sqlite")) as db:
            # The v1 schema retained the same revisions and scans, but had
            # no archive ID or record of intermediate batch boundaries.
            db.executescript("""
                DROP TABLE identity;
                DROP TABLE commits;
                PRAGMA user_version=1;
                UPDATE scans SET finished=NULL WHERE id=3;
            """)
            original = db.execute("SELECT * FROM revisions ORDER BY id").fetchall()
        before = archive.status(self.mac)
        archive.snapshot(self.mac, self.root / "v1")
        with self.assertRaisesRegex(ValueError, "upgrade"):
            self.send()
        with archive.writer(self.mac) as db:
            self.assertEqual(archive.check_format(db), 2)
        receipt = self.send()
        self.assertEqual((receipt["commits_sent"], receipt["revisions_sent"]), (3, 3))
        dest = self.inbox / "mac" / receipt["archive_id"]
        self.assertEqual(archive.status(dest), before)
        with closing(sqlite3.connect(dest / "archive.sqlite")) as db:
            self.assertEqual(db.execute("SELECT * FROM revisions ORDER BY id").fetchall(), original)
        self.capture("after")
        self.assertEqual(self.send()["revisions_sent"], 0)
        self.assertIsNotNone(archive.status(dest)[0]["finished"])

    def test_send_during_scan_stops_at_committed_batch(self):
        def events():
            for seq in range(4):
                if seq == 3:
                    ack = self.send()
                    self.assertEqual(ack["revision"], 2)
                    dest = self.inbox / "mac" / ack["archive_id"]
                    self.assertIsNone(archive.status(dest)[0]["finished"])
                yield archive.Event("lead", str(seq), 0, "message", seq, {"text": "ok"})

        counts = Counter(unsupported_transcript=1)
        with archive.writer(self.mac) as db:
            archive.capture(db, "claude-cli", events(), counts, location="/fixture", batch_size=2)
        ack = self.send()
        self.assertEqual(ack["revisions_sent"], 2)
        dest = self.inbox / "mac" / ack["archive_id"]
        self.assertEqual(archive.status(dest), archive.status(self.mac))
        self.assertEqual(archive.status(dest)[0]["counts"], counts)

    def test_lost_ack_retry_and_consumer_replay(self):
        self.capture("A")
        self.capture("B")
        self.capture("A", extra=True)
        original = receiver.Handler.reply

        def drop_after_commit(handler, status, result=None):
            if result and result["revision"] == 3:
                return  # close without sending the acknowledgment
            return original(handler, status, result)

        with patch.object(receiver.Handler, "reply", drop_after_commit):
            with self.assertRaises(RemoteDisconnected):
                self.send()
        receipt = self.send()
        self.assertEqual(receipt["revisions_sent"], 2)
        replica = self.inbox / "mac" / receipt["archive_id"]
        self.assertEqual(self.send()["commits_sent"], 0)
        self.capture("A", extra=True)
        unchanged = self.send()
        self.assertEqual((unchanged["revisions_sent"], unchanged["commits_sent"]), (0, 2))
        self.assertEqual(archive.status(replica), archive.status(self.mac))
        snapshot = self.root / "snapshot"
        archive.snapshot(replica, snapshot)
        shutil.rmtree(self.mac)
        shutil.rmtree(self.inbox)
        # Consumer fixture: an older internal run has a verified host/store/vendor
        # mapping. Re-reading a commit must not collapse edits or create a new run.
        with closing(sqlite3.connect((snapshot / "archive.sqlite").as_uri() + "?immutable=1", uri=True)) as db:
            origin, archive_id = db.execute("SELECT origin,id FROM identity").fetchone()
            self.assertEqual((origin, archive_id), ("mac", receipt["archive_id"]))
            baseline = {("mac", "opencode", "/fixture/store", "lead"): "historical-42"}
            imported = {}
            for _ in range(2):
                for rid, source, location, sid, rev, data in db.execute("""
                    SELECT r.id,r.source,s.location,r.session_id,r.rev,r.data
                    FROM revisions r JOIN scans s ON r.scan=s.id WHERE r.kind='message' ORDER BY r.id
                """):
                    logical = baseline[origin, source, location, sid]
                    imported[origin, archive_id, rid] = (logical, rev, json.loads(data)["text"])
            self.assertEqual(list(imported.values()), [("historical-42", 1, "A"), ("historical-42", 2, "B"),
                                                       ("historical-42", 3, "A")])
            self.assertEqual(db.execute("SELECT count(*) FROM scans WHERE finished IS NOT NULL").fetchone(), (4,))
            self.assertEqual(db.execute("SELECT saved FROM scans WHERE id=4").fetchone(), (0,))
            child, = db.execute("SELECT data FROM revisions WHERE session_id='child'").fetchone()
            self.assertEqual(json.loads(child)["parent_id"], "lead")
            if os.environ.get("ACAP_DEMO"):
                print("\nDrop a reply after the receiver commits, then retry")
                print("  Restored versions:", " → ".join(text for _, _, text in imported.values()))
                print(f"  Unchanged scan: {unchanged['commits_sent']} commits, {unchanged['revisions_sent']} new revisions")

    def test_same_native_id_two_peers_and_replacement_archive(self):
        self.capture("first")
        first = self.send()
        other = self.root / "other"
        self.capture("other", source=other)
        second = sender.send(other, self.endpoint, "b" * 64)
        self.mac.rename(self.root / "old")
        self.capture("replacement")
        replacement = self.send()
        self.assertNotEqual(first["archive_id"], replacement["archive_id"])
        for name, ack, text in (("mac", first, "first"), ("other", second, "other"),
                                ("mac", replacement, "replacement")):
            dest = self.inbox / name / ack["archive_id"]
            with closing(sqlite3.connect(dest / "archive.sqlite")) as db:
                self.assertEqual(db.execute("SELECT origin FROM identity").fetchone(), (name,))
                data, = db.execute("SELECT data FROM latest WHERE item_id='item'").fetchone()
                self.assertEqual(json.loads(data)["text"], text)
            with self.assertRaisesRegex(ValueError, "received archive"):
                self.capture("wrong", source=dest)

    def test_divergent_restore_and_receiver_rollback(self):
        self.capture("old")
        ack = self.send()
        replica = self.inbox / "mac" / ack["archive_id"]
        backup = self.root / "before"
        archive.snapshot(self.mac, backup)
        self.capture("new")
        head = self.send()
        with self.assertRaisesRegex(ValueError, "ahead"):
            sender.send(backup, self.endpoint, self.token)
        self.capture("different", source=backup)
        with self.assertRaisesRegex(ValueError, "disagree"):
            sender.send(backup, self.endpoint, self.token)
        self.assertEqual(self.send()["digest"], head["digest"])
        replica.rename(self.root / "disconnected")
        self.assertEqual(self.send()["revisions_sent"], 3)

    def test_invalid_body_rolls_back_and_exact_replay_is_safe(self):
        self.capture("A")
        with closing(sqlite3.connect(self.mac / "archive.sqlite")) as db:
            aid, = db.execute("SELECT id FROM identity").fetchone()
            path = "/v1/archives/" + aid
            self.assertEqual(sender.request(self.endpoint, path, self.token)["commit"], 0)
            self.assertFalse(list(self.inbox.iterdir()))

            def post(pos, corrupt=False):
                header, size, digest, end = db.execute(
                    "SELECT header,size,digest,through_revision FROM commits WHERE id=?", (pos,)).fetchone()
                body = b"".join(history.lines(db, header, 0, end))
                if corrupt:
                    body = body.replace(b"lead", b"fake")
                return sender.request(self.endpoint, path, self.token, body, size, digest)

            with self.assertRaisesRegex(ValueError, "disagree"):
                post(2)
            post(1)
            with self.assertRaisesRegex(ValueError, "400"):
                post(2, True)
            dest = self.inbox / "mac" / aid
            self.assertIsNone(archive.status(dest)[0]["finished"])
            self.assertEqual(archive.status(dest)[0]["saved"], 0)
            self.assertEqual(post(2), post(2))
            self.assertEqual(self.send()["commits_sent"], 0)

    def test_cli_private_tokens_and_unreachable_receiver(self):
        self.capture("A")
        token = self.root / "keys/token"
        private.directory(token.parent)
        token.write_text(self.token + "\n")
        config = self.root / "work.toml"
        config.write_text(f'archive="{self.mac.as_posix()}"\n[sync]\nhost="127.0.0.1"\n'
                          f'port={self.endpoint[1]}\ntoken_file="{token.as_posix()}"\n')

        def run(status):
            result = subprocess.run([*CLI, "--config", config, "sync"], capture_output=True, text=True)
            self.assertEqual(result.returncode, status, result.stderr)
            self.assertNotIn(self.token, result.stdout + result.stderr)
            return result

        if os.name != "nt":
            token.chmod(0o640)
            self.assertIn("0600", run(1).stderr)
            token.chmod(0o600)
        token.write_text("c" * 64)
        self.assertIn("refused", run(1).stderr)
        self.assertFalse(list(self.inbox.iterdir()))
        token.write_text(self.token)
        self.assertEqual(json.loads(run(0).stdout)["revisions_sent"], 2)
        self.assertEqual(json.loads(run(0).stdout)["commits_sent"], 0)
        self.server.shutdown()
        self.server.server_close()
        self.capture("B")
        run(1)
        self.assertEqual(archive.status(self.mac)[0]["saved"], 1)
        for host in ("0.0.0.0", "example.org", "192.168.0.1"):
            with self.assertRaises(ValueError):
                sender.address(host, 8767)
