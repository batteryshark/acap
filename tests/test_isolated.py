"""Isolated local-only archives: routing, mutual exclusion, CLI targeting, and sync isolation."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest
from unittest.mock import patch

from acap import __main__ as cli
from acap import private
from tests import test_sources
from tests.test_capture import CLI, Capture


class IsolatedArchives(unittest.TestCase):
    def setUp(self):
        self.fixture = Capture()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.home = self.fixture.home
        self.work = self.fixture.work
        self.private = self.fixture.private
        self.untracked = self.home / "_untracked"
        self.isolated_root = self.untracked / "haunted-vr-alt"
        self.untracked_other = self.untracked / "other"
        self.side_root = self.home / "Projects" / "side-exp"
        self.side_secret = self.side_root / "secret"
        self.docs = self.home / "Documents"
        for folder in (self.isolated_root, self.untracked_other, self.side_secret, self.docs):
            folder.mkdir(parents=True)
        self.iso_store = self.home / "store-haunted"
        self.side_store = self.home / "store-side"
        self.settings = self.fixture.settings
        for pid, worktree in (("p_hv", self.isolated_root), ("p_other", self.untracked_other),
                              ("p_side", self.side_root)):
            self.fixture.db.execute("INSERT INTO project VALUES(?,?,'demo','git',1)", (pid, str(worktree)))

    def add_session(self, sid, project_id, directory, parent=None):
        self.fixture.db.execute(
            """INSERT INTO session_v2(id,project_id,directory,parent_id,title,version,
               time_created) VALUES(?,?,?,?,?,'2.5.1',1)""",
            (sid, project_id, str(directory), parent, sid),
        )

    def write_config(self, body=None):
        if body is None:
            extra = "external_tools = true\n" if sys.platform == "darwin" else ""
            body = f'''{extra}archive = "{self.fixture.store.as_posix()}"
source = "{self.fixture.source.as_posix()}"
exclude = [
  "{self.private.as_posix()}",
  "{self.docs.as_posix()}",
  "{self.untracked.as_posix()}",
]

[isolated.haunted-vr-alt]
archive = "{self.iso_store.as_posix()}"
roots = ["{self.isolated_root.as_posix()}"]

[isolated.side]
archive = "{self.side_store.as_posix()}"
roots = ["{self.side_root.as_posix()}"]
exclude = ["{self.side_secret.as_posix()}"]
'''
        self.settings.write_text(body)

    def run_acap(self, *args, status=0):
        self.fixture.db.commit()
        run = subprocess.run([*CLI, "--config", self.settings, *args], capture_output=True, text=True)
        self.assertEqual(run.returncode, status, run.stderr + run.stdout)
        return run

    def sessions_in(self, archive_dir):
        with closing(sqlite3.connect(archive_dir / "archive.sqlite")) as db:
            return {row[0] for row in db.execute("SELECT session_id FROM latest WHERE kind='session'")}

    def dump_text(self, archive_dir):
        with closing(sqlite3.connect(archive_dir / "archive.sqlite")) as db:
            return repr(list(db.iterdump()))

    def test_routing_mutual_exclusion_and_ancestor_carve_out(self):
        self.write_config()
        # Isolated target inside an excluded ancestor (~/_untracked).
        self.add_session("hv", "p_hv", self.isolated_root)
        self.fixture.message("hv", 1, "user", {"text": f"working in {self.isolated_root}/AGENTS.md"})
        # Sibling under ~/_untracked must stay excluded everywhere.
        self.add_session("other_untracked", "p_other", self.untracked_other)
        self.fixture.message("other_untracked", 1, "user", {"text": "NEVER_CAPTURE_SIBLING"})
        # Isolated target NOT listed in base exclude must still be auto-excluded from main.
        self.add_session("side_ok", "p_side", self.side_root)
        self.fixture.message("side_ok", 1, "user", {"text": "SIDE_ONLY_TEXT"})
        self.add_session("side_hidden", "p_side", self.side_secret)
        self.fixture.message("side_hidden", 1, "user", {"text": "SIDE_SECRET_TEXT"})

        run = self.run_acap("capture")
        receipts = [json.loads(line) for line in run.stdout.splitlines()]
        self.assertEqual([r.get("isolated") for r in receipts], [None, "haunted-vr-alt", "side"])
        self.assertEqual(self.sessions_in(self.fixture.store), {"lead", "worker"})
        self.assertEqual(self.sessions_in(self.iso_store), {"hv"})
        self.assertEqual(self.sessions_in(self.side_store), {"side_ok"})

        main_dump = self.dump_text(self.fixture.store)
        iso_dump = self.dump_text(self.iso_store)
        side_dump = self.dump_text(self.side_store)
        for text in ("NEVER_CAPTURE_SIBLING", "SIDE_ONLY_TEXT", "SIDE_SECRET_TEXT"):
            self.assertNotIn(text, main_dump)
        self.assertIn("AGENTS.md", iso_dump)
        for text in ("NEVER_CAPTURE_SIBLING", "SIDE_ONLY_TEXT"):
            self.assertNotIn(text, iso_dump)
        self.assertIn("SIDE_ONLY_TEXT", side_dump)
        for text in ("NEVER_CAPTURE_SIBLING", "SIDE_SECRET_TEXT", "AGENTS.md"):
            self.assertNotIn(text, side_dump)

        # Unchanged second pass saves zero across all three archives.
        second = [json.loads(line) for line in self.run_acap("capture").stdout.splitlines()]
        self.assertTrue(all(r["saved"] == 0 for r in second))

    def test_mixed_location_session_stays_out_of_both_archives(self):
        self.write_config()
        self.fixture.session("mixed", self.work, None)
        self.fixture.message("mixed", 1, "location-switched", {
            "previous": {"directory": str(self.work)},
            "location": {"directory": str(self.isolated_root)},
        })
        self.fixture.message("mixed", 2, "user", {"text": "MIXED_NEVER_CAPTURE"})
        run = self.run_acap("capture", status=3)
        receipts = {r.get("isolated"): r for r in map(json.loads, run.stdout.splitlines())}
        self.assertEqual(receipts[None]["counts"]["unknown_location"], 1)
        self.assertNotIn("MIXED_NEVER_CAPTURE", self.dump_text(self.fixture.store))
        self.assertNotIn("MIXED_NEVER_CAPTURE", self.dump_text(self.iso_store))
        self.assertEqual(self.sessions_in(self.iso_store), set())

    def test_cross_mentions_and_sibling_leaks_trigger_exit_3_gap(self):
        self.write_config()
        # Main mentions an isolated root -> held as location gap in main.
        self.fixture.message("lead", 10, "user", {"text": f"peeked at {self.side_root}/notes.md"})
        # Isolated session mentions a sibling under ~/_untracked -> held as location gap in isolated.
        self.add_session("hv", "p_hv", self.isolated_root)
        self.fixture.message("hv", 1, "user", {"text": "clean isolated turn"})
        self.fixture.message("hv", 2, "user", {"text": f"saw {self.untracked_other}/secret.txt"})

        run = self.run_acap("capture", status=3)
        receipts = {r.get("isolated"): r for r in map(json.loads, run.stdout.splitlines())}
        self.assertEqual(receipts[None]["counts"]["location"], 1)
        self.assertEqual(receipts["haunted-vr-alt"]["counts"]["location"], 1)
        self.assertEqual(receipts["side"]["gaps"], 0)
        self.assertIn("haunted-vr-alt: opencode saved with gaps", run.stderr)
        self.assertNotIn("secret.txt", self.dump_text(self.iso_store))
        self.assertIn("clean isolated turn", self.dump_text(self.iso_store))
        self.assertNotIn("notes.md", self.dump_text(self.fixture.store))

    def test_isolated_only_gap_propagates_exit_3(self):
        self.write_config()
        self.add_session("hv", "p_hv", self.isolated_root)
        self.fixture.message("hv", 1, "user", {"text": "API_KEY=FORBIDDEN"})

        run = self.run_acap("capture", status=3)
        receipts = {r.get("isolated"): r for r in map(json.loads, run.stdout.splitlines())}
        self.assertEqual(receipts[None]["gaps"], 0)
        self.assertEqual(receipts["haunted-vr-alt"]["counts"]["credential"], 1)
        self.assertNotIn("FORBIDDEN", self.dump_text(self.iso_store))

    def test_cli_targeting_for_capture_status_and_snapshot(self):
        self.write_config()
        self.add_session("hv", "p_hv", self.isolated_root)
        self.fixture.message("hv", 1, "user", {"text": "targeted isolated capture"})

        # Capture only one isolated target; main and other isolated stores stay untouched.
        run = self.run_acap("capture", "--isolated", "haunted-vr-alt")
        receipt = json.loads(run.stdout)
        self.assertEqual(receipt["isolated"], "haunted-vr-alt")
        self.assertEqual(receipt["counts"]["sessions"], 1)
        self.assertFalse(self.fixture.store.exists())
        self.assertFalse(self.side_store.exists())
        self.assertTrue(self.iso_store.exists())

        status = json.loads(self.run_acap("status", "--isolated", "haunted-vr-alt").stdout)
        self.assertEqual(status[0]["source"], "opencode")
        self.assertEqual(status[0]["counts"]["sessions"], 1)

        snap_dir = self.home / "snap-hv"
        snap = json.loads(self.run_acap("snapshot", "--isolated", "haunted-vr-alt", str(snap_dir)).stdout)
        self.assertEqual(snap["scan"], 1)
        with closing(sqlite3.connect((snap_dir / "archive.sqlite").as_uri() + "?immutable=1", uri=True)) as db:
            self.assertEqual(db.execute("SELECT session_id FROM latest WHERE kind='session'").fetchall(), [("hv",)])

        # Unknown isolated target fails cleanly.
        bad = self.run_acap("status", "--isolated", "nope", status=1)
        self.assertIn("unknown isolated target", bad.stderr)

    def test_config_validation_rejects_bad_isolated_configs(self):
        base = f'archive = "{self.fixture.store.as_posix()}"\nsource = "{self.fixture.source.as_posix()}"\n'
        cases = [
            # Empty [isolated]
            (base + f'exclude = ["{self.private.as_posix()}"]\n[isolated]\n', "isolated"),
            # Omitted roots and empty exclude even with [isolated]
            (base + f'[isolated.a]\narchive = "{self.iso_store.as_posix()}"\nroots = ["{self.isolated_root.as_posix()}"]\n',
             "roots"),
            # Unknown key (e.g. sync) inside [isolated.a]
            (base + f'exclude = ["{self.private.as_posix()}"]\n'
             f'[isolated.a]\narchive = "{self.iso_store.as_posix()}"\nroots = ["{self.isolated_root.as_posix()}"]\n'
             'sync = true\n', "isolated.a"),
            # Reused main archive directory
            (base + f'exclude = ["{self.private.as_posix()}"]\n'
             f'[isolated.a]\narchive = "{self.fixture.store.as_posix()}"\nroots = ["{self.isolated_root.as_posix()}"]\n',
             "own archive"),
            # Reused archive directory between two isolated targets
            (base + f'exclude = ["{self.private.as_posix()}"]\n'
             f'[isolated.a]\narchive = "{self.iso_store.as_posix()}"\nroots = ["{self.isolated_root.as_posix()}"]\n'
             f'[isolated.b]\narchive = "{self.iso_store.as_posix()}"\nroots = ["{self.side_root.as_posix()}"]\n',
             "own archive"),
            # Overlapping roots between isolated targets
            (base + f'exclude = ["{self.private.as_posix()}"]\n'
             f'[isolated.a]\narchive = "{self.iso_store.as_posix()}"\nroots = ["{self.untracked.as_posix()}"]\n'
             f'[isolated.b]\narchive = "{self.side_store.as_posix()}"\nroots = ["{self.isolated_root.as_posix()}"]\n',
             "disjoint roots"),
            # Empty roots in isolated target
            (base + f'exclude = ["{self.private.as_posix()}"]\n'
             f'[isolated.a]\narchive = "{self.iso_store.as_posix()}"\nroots = []\n',
             "nonempty"),
            # Invalid target name
            (base + f'exclude = ["{self.private.as_posix()}"]\n'
             f'[isolated."bad name"]\narchive = "{self.iso_store.as_posix()}"\nroots = ["{self.isolated_root.as_posix()}"]\n',
             "target name"),
        ]
        if sys.platform == "linux":
            cases.append((
                base + f'all_work = true\n[isolated.a]\narchive = "{self.iso_store.as_posix()}"\n'
                f'roots = ["{self.isolated_root.as_posix()}"]\n',
                "all_work",
            ))
        for body, expected in cases:
            with self.subTest(expected=expected):
                self.write_config(body)
                res = self.run_acap("capture", status=1)
                self.assertIn(expected, res.stderr)
                self.assertFalse(self.fixture.store.exists())
                self.assertFalse(self.iso_store.exists())

    def test_sync_rejects_isolated_flag(self):
        self.write_config()
        res = self.run_acap("sync", "--isolated", "haunted-vr-alt", status=2)
        self.assertIn("unrecognized arguments", res.stderr)

    def test_sync_only_sends_main_archive_when_isolated_present(self):
        token = self.home / "keys" / "mac"
        private.directory(token.parent)
        token.write_text("a" * 64 + "\n")
        if os.name != "nt":
            token.chmod(0o600)
        self.write_config(f'''archive = "{self.fixture.store.as_posix()}"
source = "{self.fixture.source.as_posix()}"
exclude = ["{self.private.as_posix()}", "{self.untracked.as_posix()}"]

[isolated.haunted-vr-alt]
archive = "{self.iso_store.as_posix()}"
roots = ["{self.isolated_root.as_posix()}"]

[sync]
host = "127.0.0.1"
port = 8767
token_file = "{token.as_posix()}"
''')
        calls = []

        def fake_send(directory, endpoint, tok):
            calls.append((directory, endpoint, tok))
            return {"archive_id": "0" * 32, "commits_sent": 0, "revisions_sent": 0,
                    "commit": 1, "revision": 1, "digest": "0" * 64}

        args = type("Args", (), {"action": "sync", "config": self.settings})()
        with patch("acap.integrations.send", side_effect=fake_send), patch("builtins.print"):
            self.assertEqual(cli.run(args), 0)
        self.assertEqual(calls, [(self.fixture.store, ("127.0.0.1", 8767), "a" * 64)])

    def test_antigravity_and_claude_isolated_routing(self):
        claude = self.home / "claude" / "projects"
        ag = self.home / "antigravity"
        sid_main = "11111111-1111-4111-8111-111111111111"
        sid_iso = "22222222-2222-4222-8222-222222222222"
        sid_mix = "33333333-3333-4333-8333-333333333333"
        test_sources.write_rows(claude / "main-proj" / f"{sid_main}.jsonl", [
            {"sessionId": sid_main, "uuid": "aaaaaaaa-1111-4111-8111-111111111111",
             "type": "user", "cwd": str(self.work), "timestamp": test_sources.STAMP,
             "parentUuid": None, "message": {"role": "user", "content": "main claude"}},
        ])
        test_sources.write_rows(claude / "hv-proj" / f"{sid_iso}.jsonl", [
            {"sessionId": sid_iso, "uuid": "bbbbbbbb-2222-4222-8222-222222222222",
             "type": "user", "cwd": str(self.isolated_root), "timestamp": test_sources.STAMP,
             "parentUuid": None, "message": {"role": "user", "content": "isolated claude"}},
        ])
        (ag / "conversations").mkdir(parents=True)
        with closing(sqlite3.connect(ag / "conversation_summaries.db")) as db:
            db.execute("""CREATE TABLE conversation_summaries(
                conversation_id TEXT PRIMARY KEY, workspace_uris TEXT, parent_conversation_id TEXT,
                agent_name TEXT, title TEXT, step_count INTEGER, last_modified_time TEXT, status TEXT)""")
            for sid, uris in (
                (sid_main, [self.work.as_uri()]),
                (sid_iso, [self.isolated_root.as_uri()]),
                (sid_mix, [self.work.as_uri(), self.isolated_root.as_uri()]),
            ):
                db.execute("INSERT INTO conversation_summaries VALUES(?,?,'','','Trial',1,?,'idle')",
                           (sid, json.dumps(uris), test_sources.STAMP))
                with closing(sqlite3.connect(ag / "conversations" / f"{sid}.db")) as cdb:
                    cdb.execute("""CREATE TABLE steps(idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER,
                        step_format INTEGER, step_payload BLOB, metadata BLOB, error_details BLOB)""")
                    cdb.execute("INSERT INTO steps VALUES(0,17,3,0,?,NULL,NULL)",
                                (b"\xc2\x01\x13\x1a\x11\x0a\x0fmissing fixture",))
                    cdb.commit()
            db.commit()
        self.write_config(f'''archive = "{self.fixture.store.as_posix()}"
exclude = ["{self.private.as_posix()}", "{self.untracked.as_posix()}"]

[isolated.haunted-vr-alt]
archive = "{self.iso_store.as_posix()}"
roots = ["{self.isolated_root.as_posix()}"]

[sources]
claude-cli = "{claude.as_posix()}"
antigravity-desktop = "{ag.as_posix()}"
''')
        self.run_acap("capture")
        self.assertEqual(self.sessions_in(self.fixture.store), {sid_main})
        self.assertEqual(self.sessions_in(self.iso_store), {sid_iso})
        self.assertNotIn(sid_mix, self.dump_text(self.fixture.store))
        self.assertNotIn(sid_mix, self.dump_text(self.iso_store))


if __name__ == "__main__":
    unittest.main()
