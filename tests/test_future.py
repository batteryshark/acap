"""Formats no harness uses yet. Something new must never cost a record, and a lost record must be noticed."""
from collections import Counter
from contextlib import closing, redirect_stdout
import io
import json
import sqlite3
import sys
import unittest
from unittest.mock import patch

from acap import archive, check, readers
from acap.readers import antigravity_trajectory, claude, codex, opencode, opencode_events
from acap.scope import Scope
from tests import home
from tests.test_antigravity import conversation, pb


# What each invented part holds: work to keep, a password to mask and reasoning nobody can read.
NEW = {"text": "KEEP new", "password": "FORBIDDEN", "encrypted_content": "FORBIDDEN"}
MODEL = {"id": "m", "providerID": "p"}


@unittest.skipUnless(sys.platform == "linux", "Linux desktop policy")
class Future(unittest.TestCase):
    def setUp(self):
        self.home = home(self)
        self.work = self.home / "Projects/work"
        self.work.mkdir(parents=True)
        self.store = self.home / "store"
        self.scope = Scope(None, [], all_work=True)

    def capture(self, source, path):
        self.counts = Counter()
        with archive.writer(self.store) as db:
            events = readers.read(source, path, self.scope, self.counts, set())
            saved = archive.capture(db, source, events, self.counts, location=str(path))["saved"]
            # The check leaves records alone that are newer than the capture.
            db.execute("UPDATE scans SET started='2099-01-01 00:00:00'")
            db.commit()
        with closing(sqlite3.connect(self.store / "archive.sqlite")) as db:
            self.assertNotIn("FORBIDDEN", repr(list(db.iterdump())))
        return saved

    def rows(self, where="1"):
        with closing(sqlite3.connect(self.store / "archive.sqlite")) as db:
            return [(kind, rev, json.loads(data)) for kind, rev, data in db.execute(
                f"SELECT kind,rev,data FROM latest WHERE {where} ORDER BY session_id,seq,ordinal")]

    def check(self, source, path):
        with redirect_stdout(io.StringIO()) as out:
            code = check.run(self.store, {source: path})
        self.assertNotIn("KEEP", out.getvalue())
        return code, out.getvalue()

    def kept(self, source, path, records):
        """Everything is saved and marked, the check is content, and a scoped machine keeps only names."""
        self.capture(source, path)
        text = json.dumps(self.rows())
        for n in range(records):
            self.assertIn(f"KEEP {n}", text)
        self.assertIn("KEEP new", text)
        self.assertEqual(self.capture(source, path), 0)
        code, out = self.check(source, path)
        self.assertEqual(code, 0, out)
        self.assertEqual({line.split(":")[0] for line in out.splitlines()}, {"note"})
        self.store = self.home / "scoped"
        self.scope = Scope([self.work], [])
        self.capture(source, path)
        text = json.dumps(self.rows())
        self.assertNotIn("KEEP new", text)
        return out, text

    def opencode(self, *messages, parts=()):
        path = self.home / "opencode.db"
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""
                CREATE TABLE project(id PRIMARY KEY, worktree, name, vcs, time_created);
                CREATE TABLE session_v2(id PRIMARY KEY, project_id, directory, path DEFAULT '', parent_id,
                    fork_session_id, workspace_id, title, version, agent, model, time_created);
                CREATE TABLE session_message(id PRIMARY KEY, session_id, seq, type, data, time_created);
                CREATE TABLE session_part(message_id, session_id, ordinal, type, call_id, data, time_created);
                CREATE TABLE session_note(id PRIMARY KEY, session_id, body);
            """)
            db.execute("INSERT INTO project VALUES('p',?,'demo','git',1)", (str(self.work),))
            db.execute("INSERT INTO session_v2(id,project_id,directory,time_created) VALUES('ses_a','p',?,1)",
                       (str(self.work),))
            for n, (kind, data) in enumerate(messages):
                db.execute("INSERT INTO session_message VALUES(?,'ses_a',?,?,?,1)",
                           (f"m{n}", n, kind, json.dumps({"time": {"created": 1}, **data})))
            for n, (message, kind, data) in enumerate(parts):
                db.execute("INSERT INTO session_part VALUES(?,'ses_a',?,?,NULL,?,1)",
                           (message, n, kind, json.dumps({"type": kind, **data})))
            db.commit()
        return path

    def test_opencode(self):
        assistant = {"agent": "build", "model": MODEL, "content": []}
        tool = {"id": "c", "name": "read", "time": {"created": 1, "completed": 2, "queued": 1}, "state": {
            "status": "completed", "input": {}, "content": [{"type": "text", "text": "KEEP 5"}], "cache": NEW}}
        path = self.opencode(
            ("user", {"text": "KEEP 0"}),
            ("assistant", {**assistant, "credentialID2": NEW}),             # a new field, as on 22 December
            ("verdict", {"body": "KEEP 1", "more": NEW}),                     # a new record type
            ("user", {"prompt": "KEEP 2", "more": NEW}),                      # a renamed field
            parts=[("m1", "text", {"text": "KEEP 3"}), ("m1", "sketch", {"body": "KEEP 4", "more": NEW}), ("m1", "tool", tool)])
        with closing(sqlite3.connect(path)) as db:                            # a new table
            db.execute("INSERT INTO session_note VALUES('n','ses_a','KEEP 6')")
            db.commit()
        out, scoped = self.kept("opencode", path, 7)
        self.assertIn("1 assistant saved with the new field credentialID2", out)
        for n in (0, 3, 5):  # A refused message no longer takes its healthy parts with it.
            self.assertIn(f"KEEP {n}", scoped)
        self.assertIn("credentialID2", scoped)

    def test_command_output_that_the_tool_result_cuts_off(self):
        files = self.home / "shell/hash"
        files.mkdir(parents=True)
        (files / "sh_cut.out").write_text("KEEP 0 password=FORBIDDEN")
        (files / "sh_whole.out").write_text("short")
        tool = {"id": "c", "name": "shell", "time": {"created": 1, "completed": 2}, "state": {
            "status": "completed", "input": {}, "metadata": {"truncated": True},
            "content": [{"type": "text", "text": f"KEEP... full output saved to {files}/sh_cut.out"}]}}
        path = self.opencode(("assistant", {"agent": "build", "model": MODEL, "content": []}), parts=[("m0", "tool", tool)])
        with patch.object(opencode, "shell_output", return_value=()):
            self.capture("opencode", path)
        self.assertEqual(self.check("opencode", path), (
            3, "opencode: 1 not saved: file of command output\n"))
        self.assertEqual(self.capture("opencode", path), 1)
        self.assertIn("KEEP 0", self.rows("kind='artifact'")[0][2]["text"])
        self.assertEqual(self.check("opencode", path), (0, ""))

    def claude(self, *rows):
        path = self.home / ".claude/projects"
        file = path / "-work/lead.jsonl"
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("".join(json.dumps({"sessionId": "lead", "cwd": str(self.work), "uuid": f"u{n}",
                                            "timestamp": "2026-12-22T00:00:00Z", **row}) + "\n"
                                for n, row in enumerate(rows)))
        return path

    def test_claude(self):
        def turn(role, *blocks, **extra):
            return {"type": role, "message": {"role": role, "content": list(blocks)}, **extra}

        out, scoped = self.kept("claude-cli", self.claude(
            turn("user", {"type": "text", "text": "KEEP 0"}, intent=NEW),
            {"type": "verdict", "body": "KEEP 1", "more": NEW},
            turn("assistant", {"type": "text", "text": "KEEP 2"}, {"type": "sketch", "body": "KEEP 3", "more": NEW},
                 {"type": "tool_use", "id": "t", "name": "Read", "input": {}}),
            turn("user", {"type": "tool_result", "call": "t", "content": "KEEP 4"}),
            {"type": "user", "msg": {"content": "KEEP 5", "more": NEW}},
            {"type": "attachment", "attachment": {"type": "verdict", "body": "KEEP 6"}}), 7)
        self.assertIn("with the new field row.intent", out)
        self.assertIn("KEEP 2", scoped)
        self.assertNotIn("KEEP 3", scoped)

    def test_codex(self):
        path = self.home / ".codex"
        sid = "aaaaaaaa-0000-4000-8000-000000000001"
        file = path / f"sessions/2026/12/22/rollout-2026-12-22T00-00-00-{sid}.jsonl"
        file.parent.mkdir(parents=True)

        def message(**extra):
            return {"type": "message", "role": "user", **extra}

        rows = [("session_meta", {"id": sid, "cwd": str(self.work)}),
                ("response_item", message(content=[{"type": "input_text", "text": "KEEP 0"}], intent=NEW)),
                ("verdict", {"body": "KEEP 1", "more": NEW}),
                ("response_item", {"type": "sketch", "body": "KEEP 2", "more": NEW}),
                ("response_item", message(parts=[{"type": "input_text", "text": "KEEP 3"}])),
                ("event_msg", {"type": "item_completed", "item": {"type": "Sketch", "id": "i", "body": "KEEP 4"}})]
        file.write_text("".join(json.dumps({"type": t, "payload": p, "ordinal": n, "timestamp": "2026-12-22T00:00:00Z"})
                                + "\n" for n, (t, p) in enumerate(rows))
                        + json.dumps({"type": "event_msg", "body": {"message": "KEEP 5"}}) + "\n")
        out, scoped = self.kept("codex-cli", path, 6)
        self.assertIn("with the new field intent", out)
        self.assertIn("KEEP 0", scoped)

    def test_antigravity(self):
        app = self.home / ".gemini/antigravity-cli"
        (app / "conversations").mkdir(parents=True)
        note = pb((1, "KEEP new"), (2, "password=FORBIDDEN"), (3, "A" * 400))
        conversation(app, "lead", self.work, [
            (14, pb((19, pb((2, "KEEP 0"), (77, note))))),                       # a new field
            (999, pb((1, 999), (200, pb((1, "KEEP 1"), (2, note))))),            # a new step type
            (15, pb((20, pb((1, "KEEP 2"))), (300, note))),                      # a new block beside the reply
            (132, pb((1, 132), (141, pb((2, pb((1, "KEEP 3"))))))),              # a renamed field: 140 became 141
            (14, pb((19, pb((2, "KEEP 4")))))])
        files = app / "brain/lead/.system_generated/sketches"
        files.mkdir(parents=True)
        (files / "one.txt").write_text("KEEP 5")
        with closing(sqlite3.connect(app / "conversations/lead.db")) as db:
            db.execute("UPDATE steps SET step_format=9 WHERE idx=4")             # a new format for a known step
            db.commit()
        out, scoped = self.kept("antigravity-cli", app, 6)
        self.assertIn("19.77", out)
        self.assertIn("KEEP 2", scoped)

    def test_learning_a_format_later_is_an_ordinary_revision(self):
        path = self.claude({"type": "user", "message": {"role": "user", "content": [{"type": "text", "text": "KEEP 0"}]}})
        with patch.object(claude, "content", side_effect=ValueError):
            self.capture("claude-cli", path)
        self.assertEqual([(k, r) for k, r, _ in self.rows("item_id='u0'")], [("unknown", 1)])
        self.assertEqual(self.capture("claude-cli", path), 1)
        (kind, rev, data), = self.rows("item_id='u0'")
        self.assertEqual((kind, rev, data["payload"]["text"]), ("message", 2, "KEEP 0"))
        self.assertNotIn("not_understood", data)

    def test_a_note_ends_with_its_cause(self):
        note = "note: claude-cli: 1 verdict saved as found; this version can't read them yet\n"
        said = {"type": "user", "message": {"role": "user", "content": "KEEP 0"}}
        path = self.claude(said, {"type": "verdict", "body": "KEEP 1"})
        self.capture("claude-cli", path)
        self.assertEqual(self.check("claude-cli", path), (0, note))
        with patch.dict(claude.NOT_SAVED, verdict="we decided to leave it out"):
            self.capture("claude-cli", path)
            self.assertEqual(self.check("claude-cli", path), (0, ""))
        self.capture("claude-cli", path)
        self.assertEqual(self.check("claude-cli", path), (0, note))
        self.claude(said)  # The original is gone. Nobody can learn from it any more.
        self.capture("claude-cli", path)
        self.assertEqual(self.check("claude-cli", path), (0, ""))
        self.assertIn("KEEP 1", json.dumps(self.rows()))

    def test_a_line_broken_by_a_crash(self):
        half = '{"type":"user","password":"FORBIDDEN","text":"KEEP half' + "\n"
        path = self.claude({"type": "user", "message": {"role": "user", "content": "KEEP 0"}})
        file = path / "-work/lead.jsonl"
        good = file.read_text()
        for text, notes in ((good + half, 0), (good + half + half, 1), (good + half + half + good.replace("u0", "u1"), 0)):
            file.write_text(text)
            self.capture("claude-cli", path)
            code, out = self.check("claude-cli", path)
            self.assertEqual((code, out.count("note: ")), (0, notes), out)
            self.assertIn("KEEP half", json.dumps(self.rows()))
        path = self.home / ".codex"
        sid = "aaaaaaaa-0000-4000-8000-000000000001"
        file = path / f"sessions/rollout-2026-12-22T00-00-00-{sid}.jsonl"
        file.parent.mkdir(parents=True)
        rows = [json.dumps({"type": t, "payload": p}) + "\n" for t, p in (
            ("session_meta", {"id": sid, "cwd": str(self.work)}), ("event_msg", {"type": "user_message", "message": "KEEP 1"}))]
        file.write_text(rows[0] + half + rows[1])
        self.capture("codex-cli", path)
        self.assertEqual(self.check("codex-cli", path), (0, ""))
        self.assertEqual(json.dumps(self.rows()).count("KEEP half"), 3)

    def test_the_check_notices_what_a_reader_does_not(self):
        turn = {"agent": "build", "model": MODEL, "content": []}
        path = self.opencode(("assistant", turn), ("assistant", {**turn, "credentialID": "FORBIDDEN"}),
                             parts=[("m1", "text", {"text": "KEEP 0"})])
        whole = opencode.decode_row

        def refuse(row, *args, **kwargs):  # Like the version of 22 December, which said nothing useful about it.
            if row["id"] != "m1":
                return whole(row, *args, **kwargs)

        with patch.object(opencode, "decode_row", refuse):
            self.capture("opencode", path)
        self.assertEqual(self.check("opencode", path), (3, (
            "opencode: 1 not saved: assistant message, in 1 conversation; 1 have a field no saved one has: credentialID\n"
            "opencode: 1 not saved: text part, in 1 conversation\n")))
        self.capture("opencode", path)
        self.assertEqual(self.check("opencode", path), (0, ""))
        with closing(sqlite3.connect(self.store / "archive.sqlite")) as db:
            db.execute("UPDATE scans SET finished=NULL")
            db.commit()
        self.assertEqual(self.check("opencode", path), (3, "opencode: no capture has ever finished\n"))
        with closing(sqlite3.connect(path)) as db:  # Nothing in this table says which conversation it is from.
            db.execute("CREATE TABLE part_v3(message_id, body)")
            db.execute("INSERT INTO part_v3 VALUES('m1','KEEP 1')")
            db.commit()
        self.capture("opencode", path)
        self.assertEqual(self.check("opencode", path), (3, "opencode: 1 not saved: row in the part_v3 table\n"))
        with closing(sqlite3.connect(path)) as db:
            db.execute("ALTER TABLE session_message RENAME TO session_message_v3")
        self.capture("opencode", path)
        self.assertEqual(self.check("opencode", path), (
            3, "opencode: can't be compared (OperationalError); its layout may have changed\n"))
