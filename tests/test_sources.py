"""Different native stores may use the very same session identifier."""
from contextlib import closing
import json
import os
import sqlite3
import subprocess
import sys
import unittest
from unittest.mock import patch

from acap import __main__ as cli
from tests import test_capture


SID = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
STAMP = "2026-12-18T09:00:00.000Z"


def write_rows(path, rows):
    path.parent.mkdir(parents=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))


def trajectory(path, work):
    (path / "conversations").mkdir(parents=True)
    with closing(sqlite3.connect(path / "conversation_summaries.db")) as db:
        db.execute("""CREATE TABLE conversation_summaries(
            conversation_id TEXT PRIMARY KEY, workspace_uris TEXT, parent_conversation_id TEXT,
            agent_name TEXT, title TEXT, step_count INTEGER, last_modified_time TEXT, status TEXT)""")
        db.execute("INSERT INTO conversation_summaries VALUES(?,?,'','','Trial',1,?,'idle')",
                   (SID, json.dumps([work.as_uri()]), STAMP))
        db.commit()
    with closing(sqlite3.connect(path / "conversations" / f"{SID}.db")) as db:
        db.execute("""CREATE TABLE steps(idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER,
            step_format INTEGER, step_payload BLOB, metadata BLOB, error_details BLOB)""")
        # Native Step.error.message.text (24.3.1). No corresponding transcript.
        db.execute("INSERT INTO steps VALUES(0,17,3,0,?,NULL,NULL)",
                   (b"\xc2\x01\x13\x1a\x11\x0a\x0fmissing fixture",))
        db.commit()


class Combined(unittest.TestCase):
    def test_daily_pass_reloads_exclusions(self):
        fixture = test_capture.Capture()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.db.commit()
        # Advance once at the sleep boundary, then interrupt after the next scan.
        delays = []
        def wait(seconds):
            delays.append(seconds)
            if len(delays) == 2:
                raise KeyboardInterrupt
            fixture.settings.write_text(fixture.settings.read_text().replace(
                fixture.private.as_posix(), (fixture.work / "tests").as_posix()))

        self.addCleanup(os.umask, os.umask(0o077))
        with patch.object(sys, "argv", ["acap", "--config", str(fixture.settings), "run"]), \
                patch.object(cli.time, "sleep", wait), patch("builtins.print"):
            self.assertEqual(cli.main(), 130)
        self.assertEqual(delays, [86400, 86400])
        receipt, = fixture.run_cli("status")
        self.assertEqual(receipt["scan"], 2)
        self.assertEqual(receipt["counts"]["previously_saved_now_unavailable"], 1)
        self.assertEqual(receipt["saved"], 0)

    def test_source_namespaces_and_standalone_restore(self):
        fixture = test_capture.Capture()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.db.commit()
        home, work = fixture.home, fixture.work
        stores = {"opencode": fixture.source}
        for client in ("cli", "desktop"):
            claude = home / f"claude-{client}" / "projects"
            codex = home / f"codex-{client}"
            ag = home / f"antigravity-{client}"
            stores[f"claude-{client}"] = claude
            stores[f"codex-{client}"] = codex
            stores[f"antigravity-{client}"] = ag
            write_rows(claude / "demo" / f"{SID}.jsonl", [
                {"sessionId": SID, "uuid": "11111111-2222-4333-8444-555555555555",
                 "type": "user", "cwd": str(work), "timestamp": STAMP, "parentUuid": None,
                 "message": {"role": "user", "content": "hello from Claude"}},
            ])
            write_rows(codex / "sessions" / f"rollout-2026-12-18T09-00-00-{SID}.jsonl", [
                {"timestamp": STAMP, "ordinal": 0, "type": "session_meta",
                 "payload": {"cwd": str(work), "id": SID, "timestamp": STAMP,
                             "originator": "Codex Desktop" if client == "desktop" else "codex_cli_rs"}},
                {"timestamp": STAMP, "ordinal": 1, "type": "response_item",
                 "payload": {"type": "message", "role": "user",
                             "content": [{"type": "input_text", "text": "hello from Codex"}]}},
            ])
            trajectory(ag, work)
        fixture.settings.write_text(f'archive = "{fixture.store.as_posix()}"\nroots = ["{work.as_posix()}"]\n[sources]\n'
                                    + "".join(f'{name} = "{path.as_posix()}"\n' for name, path in stores.items()))
        for repeat in (False, True):
            run = subprocess.run([*test_capture.CLI, "--config", fixture.settings, "capture"],
                                 text=True, capture_output=True)
            self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
            receipts = {r["source"]: r for r in map(json.loads, run.stdout.splitlines())}
            self.assertEqual(receipts.keys(), stores.keys())
            if os.environ.get("ACAP_DEMO"):
                if not repeat:
                    print(f"\nCapturing {len(stores)} stores")
                    for name, receipt in receipts.items():
                        print(f"  {name:22}  {receipt['saved']} saved")
                total = sum(r["saved"] for r in receipts.values())
                print(f"  {'Unchanged pass' if repeat else 'First pass':22}  {total} saved")
            for name, receipt in receipts.items():
                self.assertEqual(receipt["saved"] == 0, repeat, name)
        snapshot = home / "restored"
        receipt = fixture.run_cli("snapshot", snapshot)
        with closing(sqlite3.connect((snapshot / "archive.sqlite").as_uri() + "?immutable=1", uri=True)) as db:
            self.assertEqual(db.execute(
                "SELECT count(DISTINCT source) FROM latest WHERE kind='session'"
            ).fetchone(), (7,))
            if os.environ.get("ACAP_DEMO"):
                print(f"  Verified the standalone snapshot through revision {receipt['last_revision_id']}.")
            for kind, text in (("error", "missing fixture"), ("message", "hello from Claude"),
                               ("message", "hello from Codex")):
                self.assertEqual(db.execute(
                    "SELECT count(*) FROM revisions WHERE kind=? AND data LIKE ?",
                    (kind, f"%{text}%")
                ).fetchone(), (2,), text)
