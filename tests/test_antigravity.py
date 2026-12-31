"""Disposable Antigravity stores. No harness installation or protobuf package."""
import base64
from collections import Counter
from contextlib import closing
import json
import os
import shutil
import sqlite3
import unittest

from acap import archive
from acap.readers import antigravity
from acap.scope import Scope
from tests import alias, home


LEAD = "aaaaaaaa-0000-4000-8000-000000000001"
WORKER = "bbbbbbbb-0000-4000-8000-000000000002"
DENIED = "cccccccc-0000-4000-8000-000000000003"


def varint(n):
    raw = bytearray()
    while n >= 128:
        raw.append((n & 127) | 128)
        n >>= 7
    raw.append(n)
    return raw


def pb(*fields):
    stream = bytearray()
    for key, value in fields:
        if isinstance(value, int):
            stream += varint(key << 3) + varint(value)
        else:
            if isinstance(value, str):
                value = value.encode()
            stream += varint(key << 3 | 2) + varint(len(value)) + value
    return bytes(stream)


def conversation(app, sid, workspace, steps, parent="", *, summary=True):
    uri = workspace.as_uri()
    with closing(sqlite3.connect(app / "conversations" / f"{sid}.db")) as db:
        db.executescript("""
            CREATE TABLE trajectory_metadata_blob(id PRIMARY KEY, data BLOB);
            CREATE TABLE steps(idx INTEGER PRIMARY KEY, step_type, step_payload BLOB,
                status DEFAULT 3, step_format DEFAULT 0, metadata BLOB, error_details BLOB);
        """)
        db.execute("INSERT INTO trajectory_metadata_blob VALUES('main', ?)", (pb((1, pb((1, uri)))),))
        db.executemany("INSERT INTO steps(idx,step_type,step_payload) VALUES(?,?,?)",
                       ((i, kind, payload) for i, (kind, payload) in enumerate(steps)))
        db.commit()
    if summary:
        with closing(sqlite3.connect(app / "conversation_summaries.db")) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS conversation_summaries(
                conversation_id PRIMARY KEY, parent_conversation_id, workspace_uris,
                project_id, step_count, title, raw_summary)""")
            db.execute("INSERT INTO conversation_summaries VALUES(?,?,?,'demo',?,'Tests','FORBIDDEN')",
                       (sid, parent, json.dumps([uri]), len(steps)))
            db.commit()


def fixture(app, work):
    """Build the lead, worker and mirrored logs under an empty app path."""
    (app / "conversations").mkdir(parents=True)
    brain = app / "brain" / WORKER
    logs = brain / ".system_generated/logs"
    logs.mkdir(parents=True)
    upload = brain / ".user_uploaded/demo.png"
    upload.parent.mkdir()
    upload.write_bytes(b"\x89PNG\r\n\x1a\nfixture")
    (brain / "task.md").write_text("Run checks")
    call = pb((1, "c1"), (2, "run_command"), (3, '{"CommandLine":"make check"}'), (7, "FORBIDDEN"))
    planner = pb((8, "Running checks"), (3, "Visible step thought"), (7, call), (14, "FORBIDDEN"))
    user = pb((2, "Try this"), (9, pb((1, "image/png"), (5, str(upload)), (6, "FORBIDDEN"))))
    conversation(app, LEAD, work, [(14, pb((19, pb((2, "Ask a worker")))))])
    conversation(app, WORKER, work / "nested checkout", [
        (14, pb((1, 14), (19, user))),
        (15, pb((1, 15), (20, planner))),
        (132, pb((1, 132), (5, pb((4, call))), (140, pb((2, pb((1, "make: failed"))))))),
        (17, pb((1, 17), (24, pb((3, pb((2, "execution stopped"))))))),
    ], LEAD)
    records = [
        {"step_index": 0, "type": "USER_INPUT", "content": "<USER_REQUEST>Try this</USER_REQUEST>",
         "media": [{"mime_type": "image/png", "uri": upload.as_uri()}]},
        {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Running checks",
         "thinking": "Visible step thought", "thinking_summary": "One test target",
         "tool_calls": [{"name": "run_command", "args": {"CommandLine": "make check"}}]},
        {"step_index": 2, "type": "GENERIC", "content": "Created At: 12:00\nmake: failed"},
    ]
    full = "".join(json.dumps(row) + "\n" for row in records)
    (logs / "transcript_full.jsonl").write_text(full)
    (logs / "transcript.jsonl").write_text(full)


class Antigravity(unittest.TestCase):
    def setUp(self):
        self.home = home(self)
        self.work = self.home / "Projects/work"
        self.private = self.work / "private"
        self.private.mkdir(parents=True)
        alias(self.work / "alias", self.private)
        self.scope = Scope([self.work], [self.private])
        self.app = self.home / ".gemini/antigravity"
        self.store = self.home / "store"

    def capture(self, name="antigravity-desktop"):
        with archive.writer(self.store) as db:
            prior = {r[0] for r in db.execute(
                "SELECT session_id FROM latest WHERE source=? AND kind='session'", (name,))}
            counts = Counter()
            events = antigravity.read(self.app, self.scope, counts, prior)
            return archive.capture(db, name, events, counts, location=str(self.app))

    def test_database_only_error(self):
        for name in ("antigravity-cli", "antigravity-desktop"):
            self.app = self.home / ".gemini" / ("antigravity" if name.endswith("desktop") else name)
            fixture(self.app, self.work)
            self.assertEqual(self.capture(name)["counts"], {"sessions": 2})
            self.assertEqual(self.capture(name)["saved"], 0)
            shutil.rmtree(self.app)
        copy = self.home / "snapshot"
        archive.snapshot(self.store, copy)
        path = copy / "archive.sqlite"
        self.assertNotIn(b"FORBIDDEN", path.read_bytes())
        with closing(sqlite3.connect(path.as_uri() + "?immutable=1", uri=True)) as db:
            rows = db.execute("""
                SELECT s.source, json_extract(s.data,'$.parent_id'), json_extract(s.data,'$.directory'),
                       json_extract(c.data,'$.payload.input.CommandLine'), json_extract(r.data,'$.payload.output'),
                       e.seq, json_extract(e.data,'$.step_type'), json_extract(e.data,'$.origin'),
                       json_extract(e.data,'$.payload.error')
                FROM latest s JOIN latest c USING(source,session_id)
                JOIN latest r USING(source,session_id) JOIN latest e USING(source,session_id)
                WHERE s.kind='session' AND c.kind='tool_call' AND r.kind='tool_result' AND e.kind='error'
                AND json_extract(c.data,'$.call_id')=json_extract(r.data,'$.call_id') ORDER BY s.source
            """).fetchall()
            self.assertEqual(rows, [(name, LEAD, str(self.work / "nested checkout"), "make check",
                                     "make: failed", 3, 17, "database", "execution stopped")
                                    for name in ("antigravity-cli", "antigravity-desktop")])
            if os.environ.get("ACAP_DEMO"):
                print("\nAntigravity after deleting both source stores")
                for source, _, _, command, result, _, _, origin, error in rows:
                    print(f"  {source:22}  {command} → {result} ({origin}: {error})")
            by_kind = dict(db.execute("SELECT kind,count(*) FROM latest GROUP BY kind"))
            self.assertEqual(by_kind, {"project": 4, "session": 4, "message": 6, "tool_call": 2,
                                       "tool_result": 2, "thinking": 2, "error": 2, "artifact": 2, "media": 2})
            data, = db.execute("SELECT data FROM latest WHERE kind='media' LIMIT 1").fetchone()
            self.assertEqual(base64.b64decode(json.loads(data)["base64"]), b"\x89PNG\r\n\x1a\nfixture")

    def test_wal_change_without_summary_or_log(self):
        (self.app / "conversations").mkdir(parents=True)
        conversation(self.app, WORKER, self.work, [(14, pb((19, pb((2, "first")))))], summary=False)
        self.capture()
        with closing(sqlite3.connect(self.app / "conversations" / f"{WORKER}.db")) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("UPDATE steps SET step_payload=?", (pb((19, pb((2, "changed")))),))
            writer.commit()
            self.assertEqual(self.capture()["saved"], 1)
            self.assertEqual(self.capture()["saved"], 0)
            writer.execute("UPDATE trajectory_metadata_blob SET data=?", (pb((7, self.private.as_uri())),))
            writer.commit()
            self.assertEqual(self.capture()["counts"],
                             {"excluded_sessions": 1, "previously_saved_now_unavailable": 1})

    def test_exclusions_cross_links_and_media(self):
        fixture(self.app, self.work)
        brain = self.app / "brain" / WORKER
        hidden = self.work / "external.png"
        hidden.write_bytes(b"FORBIDDEN")
        upload = brain / ".user_uploaded/demo.png"
        upload.unlink()
        alias(upload, hidden)
        alias(brain / "leak.md", hidden)
        conversation(self.app, DENIED, self.work / "alias", [(14, pb((19, pb((2, "FORBIDDEN")))))], LEAD)
        conversation(self.app, "outside", self.home, [], LEAD)
        with closing(sqlite3.connect(self.app / "conversation_summaries.db")) as db:
            db.execute("UPDATE conversation_summaries SET workspace_uris=? WHERE conversation_id=?",
                       (json.dumps([self.work.as_uri()]), DENIED))
            db.commit()
        call = pb((1, "unsafe"), (2, "view_file"), (3, '{"AbsolutePath":"alias/secret"}'))
        with closing(sqlite3.connect(self.app / "conversations" / f"{LEAD}.db")) as db:
            db.executemany("INSERT INTO steps(idx,step_type,step_payload) VALUES(?,?,?)", [
                (1, 15, pb((20, pb((7, call))))),
                (2, 132, pb((5, pb((4, pb((1, "unsafe"))))), (140, pb((2, pb((1, "FORBIDDEN"))))))),
                (3, 14, pb((19, pb((2, f"From {DENIED}: FORBIDDEN"))))),
                (4, 14, pb((19, pb((2, "password=FORBIDDEN"))))),
                (5, 14, pb((19, pb((2, "<conversation_history>FORBIDDEN</conversation_history>"))))),
                (6, 101, pb((114, pb((1, "FORBIDDEN"), (3, "agent_message"))))),
            ])
            db.commit()
        counts = self.capture()["counts"]
        self.assertEqual(counts["excluded_sessions"], 2)
        self.assertEqual(counts["sessions"], 2)
        for gap in ("location", "relay", "credential", "opaque", "unavailable_media", "unverified_result"):
            self.assertIn(gap, counts)
        data = (self.store / "archive.sqlite").read_bytes()
        self.assertNotIn(b"FORBIDDEN", data)
        self.assertNotIn(base64.b64encode(b"FORBIDDEN"), data)
        self.assertNotIn(DENIED.encode(), data)

    def test_split_log_and_unsupported_steps(self):
        (self.app / "conversations").mkdir(parents=True)
        conversation(self.app, LEAD, self.work, [
            (999, pb((1, 999), (19, pb((2, "FORBIDDEN"))))),
            (14, b"\x9a\x01\x80"), (132, pb((1, 132))),
            (17, pb((24, pb((3, pb((1, "DB only"))))))),
        ])
        chunks = self.app / "brain" / LEAD / ".system_generated/logs/chunks/transcript_full"
        chunks.mkdir(parents=True)
        raw = '{"type":"USER_INPUT","step_index":4,"content":"café"}\n'.encode()
        (chunks / "9.jsonl").write_bytes(raw[:-4])
        (chunks / "10.jsonl").write_bytes(raw[-4:] + raw + b'{"step_index":')
        counts = self.capture()["counts"]
        self.assertEqual(counts, {"sessions": 1, "log_only": 1, "unsupported_step": 1,
                                  "unreadable": 2, "invalid_log_index": 1, "partial_tail": 1})
        with closing(sqlite3.connect(self.store / "archive.sqlite")) as db:
            self.assertEqual(db.execute("""
                SELECT kind,seq,json_extract(data,'$.payload.text') FROM latest WHERE seq>=0 ORDER BY seq
            """).fetchall(), [("unknown", n, None) for n in range(3)] + [("error", 3, None), ("message", 4, "café")])

    def test_format_is_per_step_even_if_a_log_mirrors_it(self):
        fixture(self.app, self.work)
        with closing(sqlite3.connect(self.app / "conversations" / f"{WORKER}.db")) as db:
            db.execute("UPDATE steps SET step_format=1 WHERE idx=0")
            db.commit()
        counts = self.capture()["counts"]
        self.assertEqual(counts["unsupported_step_format"], 1)
        with closing(sqlite3.connect(self.store / "archive.sqlite")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM latest WHERE data LIKE '%Try this%'").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT count(*) FROM latest WHERE kind='error'").fetchone(), (1,))

    def test_adjacent_log_swap_preserves_supplement_and_hidden_flag(self):
        fixture(self.app, self.work)
        log = self.app / "brain" / WORKER / ".system_generated/logs/transcript_full.jsonl"
        user, planner, result = map(json.loads, log.read_text().splitlines())
        result["hidden"] = True
        log.write_text("".join(json.dumps(row) + "\n" for row in (user, result, planner)))
        self.assertEqual(self.capture()["counts"], {"sessions": 2, "hidden": 1})
        with closing(sqlite3.connect(self.store / "archive.sqlite")) as db:
            self.assertEqual(db.execute("SELECT kind FROM latest WHERE kind IN ('thinking','tool_result')"
                                        ).fetchall(), [("thinking",)])

    def test_worker_needs_its_own_location_and_relay_proof(self):
        (self.app / "conversations").mkdir(parents=True)
        conversation(self.app, DENIED, self.private, [])
        conversation(self.app, WORKER, self.work, [
            (14, pb((19, pb((2, "FORBIDDEN parent task"))))),
            (15, pb((20, pb((8, "own answer"))))),
            (23, pb((30, pb((5, "FORBIDDEN compaction"))))),
            (15, pb((20, pb((8, "FORBIDDEN hidden"))))),
        ], DENIED)
        logs = self.app / "brain" / WORKER / ".system_generated/logs"
        logs.mkdir(parents=True)
        (logs / "transcript_full.jsonl").write_text(
            '{"step_index":3,"type":"PLANNER_RESPONSE","hideFromUser":true}\n')
        (self.app / "conversations" / "legacy.pb").write_bytes(b"FORBIDDEN")
        (self.app / "knowledge").mkdir()
        (self.app / "knowledge/unscoped.md").write_text("FORBIDDEN")
        counts = self.capture()["counts"]
        self.assertEqual(counts, {"sessions": 1, "excluded_sessions": 1, "relay": 3, "hidden": 1,
                                  "unsupported_legacy": 1, "unknown_location": 1,
                                  "unsupported_knowledge": 1})
        data = (self.store / "archive.sqlite").read_bytes()
        self.assertIn(b"own answer", data)
        self.assertNotIn(b"FORBIDDEN", data)
        self.assertNotIn(DENIED.encode(), data)

    @unittest.skipUnless(__import__("sys").platform == "linux", "Linux desktop policy")
    def test_all_work_keeps_random_uuids_thinking_and_masks_credentials(self):
        self.scope = Scope(None, [], all_work=True)
        (self.app / "conversations").mkdir(parents=True)
        planner = pb((8, "answer"), (3, "deep visible reasoning"), (14, "FORBIDDEN"))
        conversation(self.app, WORKER, self.work, [
            (14, pb((1, 14), (19, pb((2, f"check {DENIED} with password=FORBIDDEN"))))),
            (15, pb((1, 15), (20, planner))),
        ])
        counts = self.capture()["counts"]
        self.assertEqual(counts, {"sessions": 1, "masked_message": 1})
        raw = (self.store / "archive.sqlite").read_bytes()
        self.assertIn(b"deep visible reasoning", raw)
        self.assertIn(DENIED.encode(), raw)
        self.assertNotIn(b"FORBIDDEN", raw)

    @unittest.skipUnless(__import__("sys").platform == "linux", "Linux desktop policy")
    def test_a_secret_field_in_a_json_result_is_masked_in_the_saved_text(self):
        self.scope = Scope(None, [], all_work=True)
        (self.app / "conversations").mkdir(parents=True)
        result = '{"token": "FORBIDDEN", "password": "FORBIDDEN", "status": "kept"}'
        call = pb((8, "reading"), (7, pb((1, "c"), (2, "run_command"), (3, '{"CommandLine":"status"}'))))
        conversation(self.app, WORKER, self.work, [
            (15, pb((1, 15), (20, call))),
            (132, pb((1, 132), (5, pb((4, pb((1, "c"), (2, "run_command"))))), (140, pb((2, pb((1, result))))))),
        ])
        self.assertEqual(self.capture()["counts"], {"sessions": 1, "masked_tool": 1})
        raw = (self.store / "archive.sqlite").read_bytes()
        self.assertIn(b"kept", raw)
        self.assertNotIn(b"FORBIDDEN", raw)

    def test_stripped_planner_step_backfills_calls_crlf_and_known_sidecars(self):
        (self.app / "conversations").mkdir(parents=True)
        # Compacted DB planner step retains only response_id (20.15); tool_calls live in transcript.
        conversation(self.app, WORKER, self.work, [
            (15, pb((1, 15), (20, pb((15, "resp_id_0123456789abcde"))))),
            (132, pb((1, 132), (5, pb((4, pb((1, "call_999"), (2, "run_command"))))),
                     (140, pb((2, pb((1, "line1\r\nline2"))))))),
            (132, pb((1, 132), (5, pb((4, pb((1, "call_rogue"), (2, "edit_file"))))),
                     (140, pb((2, pb((1, "FORBIDDEN"))))))),
        ])
        brain = self.app / "brain" / WORKER
        logs = brain / ".system_generated/logs"
        logs.mkdir(parents=True)
        (logs / "transcript_full.jsonl").write_text(
            json.dumps({"step_index": 0, "type": "PLANNER_RESPONSE",
                        "tool_calls": [{"name": "run_command", "args": {"CommandLine": "echo hi"}}]}) + "\n"
            + json.dumps({"step_index": 1, "type": "GENERIC", "content": "line1\nline2"}) + "\n"
        )
        for folder in (brain / "scratch", brain / ".system_generated/messages", brain / ".system_generated/tasks"):
            folder.mkdir(parents=True)
            (folder / "note.txt").write_text("temp")
        counts = self.capture()["counts"]
        self.assertEqual(counts, {"sessions": 1, "unverified_result": 1})
        with closing(sqlite3.connect(self.store / "archive.sqlite")) as db:
            kinds = [r[0] for r in db.execute("SELECT kind FROM latest WHERE kind LIKE 'tool_%' ORDER BY kind")]
            self.assertEqual(kinds, ["tool_call", "tool_result"])
            raw = (self.store / "archive.sqlite").read_bytes()
            self.assertIn(b"echo hi", raw)
            self.assertIn(b"line1", raw)
            self.assertNotIn(b"FORBIDDEN", raw)
