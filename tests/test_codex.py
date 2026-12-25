"""Synthetic Codex homes. Read the saved evidence through SQLite, without Codex."""
from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import unittest

from acap import archive
from acap.readers import codex, streams
from acap.scope import Scope
from tests import alias, home


def record(origin, **payload):
    return {"type": origin, "payload": payload}


def message(text, role="assistant"):
    return record("response_item", type="message", role=role,
                  content=[{"type": "output_text", "text": text}])


def lines(rows):
    return "".join(json.dumps(row) + "\n" for row in rows)


class Codex(unittest.TestCase):
    def setUp(self):
        self.home = home(self)
        self.work = self.home / "Projects/work"
        self.private = self.work / "private"
        self.private.mkdir(parents=True)
        alias(self.work / "alias", self.private)
        self.scope = Scope([self.work], [self.private])
        self.db = self.enterContext(closing(sqlite3.connect(":memory:")))
        archive.initialize(self.db)

    def store(self, name, schema):
        db = self.enterContext(closing(sqlite3.connect(self.home / name)))
        db.executescript("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;" + schema)
        return db

    def rollout(self, sid, *body, folder="sessions/2026/12/17", suffix="", start=0, **meta):
        path = self.home / folder / f"rollout-2026-12-17T03-02-01-{sid}{suffix}.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        header = record("session_meta", id=sid, **{"cwd": str(self.work), **meta})
        path.write_text(lines(dict(row, ordinal=i, timestamp=f"time-{i}")
                              for i, row in enumerate((header, *body), start)))
        return path

    def scan(self, source="codex-cli"):
        prior = {r[0] for r in self.db.execute(
            "SELECT session_id FROM latest WHERE source=? AND kind='session'", (source,))}
        self.counts = Counter()
        events = codex.read(self.home, self.scope, self.counts, prior)
        result = archive.capture(self.db, source, events, self.counts, location=str(self.home), batch_size=2)
        self.assertNotIn("FORBIDDEN", repr(list(self.db.iterdump())))
        return result["saved"]

    def data(self, kind):
        return [json.loads(r[0]) for r in self.db.execute(
            "SELECT data FROM latest WHERE kind=? ORDER BY session_id,seq", (kind,))]

    def test_worker_tool_revision_recovery(self):
        self.rollout("lead", message("again"), message("again"))
        source = {"subagent": {"thread_spawn": {"parent_thread_id": "lead", "agent_role": "tester"}}}
        image = {"type": "input_image", "image_url": "data:image/png;base64,YWJj"}
        arguments = json.dumps({"cmd": "unzip -l lost.zip"})
        worker = self.rollout("worker",
            record("turn_context", model="test", cwd=str(self.work / "later")),
            record("response_item", type="function_call", name="exec_command", call_id="c", arguments=arguments),
            record("response_item", type="function_call_output", call_id="c", output="Exit code: 1\nmissing"),
            record("response_item", type="message", role="user", content=[image]),
            record("event_msg", type="error", message="stopped", response={"body": "FORBIDDEN"}),
            source=source, originator="codex_cli_rs", cwd=str(self.work / "nested"))
        self.assertEqual(self.scan(), 9)
        self.assertEqual(self.counts, {"sessions": 2})
        self.assertEqual(self.scan(), 0)
        (self.work / "later").mkdir()
        (self.work / "later/lost.zip").write_text("FORBIDDEN")
        self.assertEqual(self.scan(), 0)
        text = worker.read_text()
        worker.write_text(text.replace("missing", "changed"))
        self.assertEqual(self.scan(), 1)
        worker.write_text(text)
        self.assertEqual(self.scan(), 1)
        self.assertEqual(self.db.execute("""
            SELECT rev,seq,json_extract(data,'$.payload.output') FROM revisions
            WHERE session_id='worker' AND kind='tool_result' ORDER BY rev
        """).fetchall(), [(1, 3, "Exit code: 1\nmissing"), (2, 3, "Exit code: 1\nchanged"),
                           (3, 3, "Exit code: 1\nmissing")])
        worker = self.data("session")[1]
        self.assertEqual((worker["directory"], worker["parent_id"], worker["agent_role"]),
                         (str(self.work / "nested"), "lead", "tester"))
        self.assertEqual(self.data("tool_call")[0]["payload"]["arguments"], arguments)
        self.assertEqual(self.data("tool_result")[0]["call_id"], "c")
        self.assertEqual(self.data("message")[-1]["payload"]["content"], [image])
        self.assertEqual(self.data("error")[0]["payload"]["message"], "stopped")

    def test_archived_legacy_and_incomplete_streams(self):
        old = self.rollout("old", folder="archived_sessions")
        old.write_text(lines([
            {"id": "old", "cwd": str(self.work), "timestamp": "earlier"},
            {"record_type": "state"},
            {"type": "local_shell_call", "action": {"command": ["false"]}},
            {"type": "function_call_output", "output": {"success": False, "content": "failed"}},
        ]) + "not JSON\n" + lines([record("event_msg", type="user_message", message="visible")]) + '{"type":')
        self.scan()
        self.assertEqual(self.counts, {"sessions": 1, "unreadable": 1, "partial_tail": 1,
                                       "ordinal_discontinuity": 1})
        self.assertEqual(self.data("message")[0]["line"], 6)
        self.assertEqual(self.data("tool_result")[0]["payload"]["output"]["content"], "failed")
        self.assertTrue(self.data("session")[0]["rollout"].startswith("archived_sessions/"))
        with old.open("a") as f:
            f.write('"event_msg","payload":{"type":"agent_message","message":"resumed"}}\n')
        self.assertEqual(self.scan(), 1)
        self.assertEqual(self.data("message")[1]["line"], 7)

    def test_desktop_pages_zstd_twins_and_no_item_projection(self):
        sid = "aaaaaaaa-0000-7000-8000-000000000001"
        page = "bbbbbbbb-0000-7000-8000-000000000002"
        self.store("thread_history_1.sqlite", "CREATE TABLE thread_items(thread_id,item_json);")
        self.rollout(sid, message("first"), originator="Codex Desktop")
        plain = self.rollout(sid, message("second"), suffix="_" + page, folder="archived_sessions",
                             start=2, history_base={"thread_id": sid, "end_ordinal_exclusive": 2})
        raw = plain.read_bytes()
        if streams.zstd:
            compressed = b"".join(streams.zstd.compress(part) for part in (raw[:100], raw[100:]))
        elif shutil.which("zstd"):
            compressed = subprocess.check_output(["zstd", "-cq"], input=raw)
        else:
            self.skipTest("no zstd decoder")
        Path(str(plain) + ".zst").write_bytes(compressed)
        plain.write_bytes(raw.replace(b"second", b"active"))
        self.scan("codex-desktop")
        self.assertEqual(self.counts, {"sessions": 1})
        self.assertIn("active", repr(self.data("message")))
        plain.unlink()
        self.scan("codex-desktop")
        self.assertEqual(self.scan("codex-desktop"), 0)
        self.assertEqual(self.db.execute("""
            SELECT session_id,seq,json_extract(data,'$.payload.content[0].text')
            FROM latest WHERE kind='message' ORDER BY seq
        """).fetchall(), [(sid, 1, "first"), (sid, 3, "second")])

    def test_projects_stage_one_memories_and_state_links(self):
        state = self.store("state_5.sqlite", """
            CREATE TABLE threads(id PRIMARY KEY, cwd, model, project_id);
            CREATE TABLE thread_spawn_edges(child_thread_id PRIMARY KEY,parent_thread_id);
            INSERT INTO thread_spawn_edges VALUES('worker','lead');
            CREATE TABLE projects(id PRIMARY KEY, name, metadata);
            INSERT INTO projects VALUES('one','fixture','{"color":"blue"}'),
                ('mixed','FORBIDDEN','{}'), ('none','FORBIDDEN','{}');
            CREATE TABLE project_roots(project_id, position, path);
        """)
        state.execute("INSERT INTO threads VALUES('lead', ?, 'test-model', 'one')", (str(self.work),))
        state.executemany("INSERT INTO project_roots VALUES(?,?,?)",
                          [("one", 0, str(self.work)), ("mixed", 0, str(self.work)),
                           ("mixed", 1, str(self.work / "alias"))])
        state.commit()
        memory = self.store("memories_1.sqlite", """
            CREATE TABLE stage1_outputs(thread_id PRIMARY KEY,raw_memory,rollout_summary,generated_at);
            INSERT INTO stage1_outputs VALUES('lead','remember this','brief',3),
                ('denied','FORBIDDEN','FORBIDDEN',4),('missing','FORBIDDEN','FORBIDDEN',4);
        """)
        self.rollout("lead")
        self.rollout("worker", message("nested"))
        self.rollout("denied", cwd=str(self.private))
        (self.home / "session_index.jsonl").write_text(lines(
            [{"id": "lead", "thread_name": "old"}, {"id": "lead", "thread_name": "updated"}]))
        self.scan()
        self.assertEqual(self.counts["unknown_project"], 2)
        self.assertEqual(self.data("project")[0]["metadata"], {"color": "blue"})
        lead, worker = self.data("session")
        self.assertEqual((lead["project_id"], lead["title"], worker["parent_id"]), ("one", "updated", "lead"))
        self.assertEqual(self.data("memory"), [{"thread_id": "lead", "raw_memory": "remember this",
                                                "rollout_summary": "brief", "generated_at": 3}])
        memory.execute("UPDATE stage1_outputs SET raw_memory='edit' WHERE thread_id='lead'")
        memory.commit()
        self.assertEqual(self.scan(), 1)
        self.assertEqual(self.data("memory")[0]["raw_memory"], "edit")

    def test_replay_boundary_and_independent_worker_scope(self):
        self.rollout("denied", message("FORBIDDEN"), cwd=str(self.work / "alias"))
        self.rollout("fork", message("FORBIDDEN"), forked_from_id="denied")
        self.rollout("next", message("FORBIDDEN"), forked_from_id="fork")
        self.rollout("worker", record("session_meta", id="denied", cwd=str(self.private)),
                     message("FORBIDDEN"), message("FORBIDDEN", "user"), message("local"),
                     parent_thread_id="denied", subagent_history_start_ordinal=3)
        self.rollout("mixed", message("FORBIDDEN"), runtime_workspace_roots=[str(self.work), str(self.private)])
        moving = self.rollout("moving", message("before"))
        self.scan()
        self.assertEqual(self.counts["excluded_sessions"], 1)
        self.assertEqual(self.counts["unresolved_fork"], 2)
        self.assertEqual(self.counts["sessions"], 2)
        self.assertIn("local", repr(self.data("message")))
        with moving.open("a") as f:
            f.write(lines([record("turn_context", cwd=str(self.private)), message("FORBIDDEN")]))
        self.assertEqual(self.scan(), 0)
        self.assertEqual(self.counts["previously_saved_now_unavailable"], 1)

    def test_relay_credentials_and_call_scope_propagate(self):
        self.rollout("outside", cwd=str(self.home / "elsewhere"))
        self.rollout("child", parent_thread_id="lead")
        self.rollout("lead",
            message('<subagent_notification>{"agent_id":"outside","status":"FORBIDDEN"}</subagent_notification>'),
            message('<subagent_notification>{"agent_id":"child","status":"done"}</subagent_notification>'),
            record("event_msg", type="collab_waiting_end", statuses={"outside": "FORBIDDEN"}),
            record("event_msg", type="agent_message", sender_thread_id="outside", message="FORBIDDEN"),
            record("response_item", type="agent_message", author="outside", content="FORBIDDEN"),
            record("response_item", type="function_call", call_id="a", name="wait", arguments='{"ids":["outside"]}'),
            record("response_item", type="function_call_output", call_id="a", output="FORBIDDEN"),
            record("response_item", type="function_call", call_id="b", name="read",
                   arguments='{"path":"alias/file"}'),
            record("response_item", type="function_call_output", call_id="b", output="FORBIDDEN"),
            message("API_KEY=FORBIDDEN"), message("safe"))
        self.scan()
        self.assertEqual(self.counts["credential"], 1)
        self.assertEqual(self.counts["held_tool"], 2)
        self.assertEqual(len(self.data("message")), 2)
        self.assertIn("done", repr(self.data("message")))

    def test_changed_rollout_between_passes_is_not_admitted_under_old_header(self):
        self.rollout("lead", message("original"))
        counts = Counter()
        stream = codex.read(self.home, self.scope, counts, set())
        self.assertEqual(next(stream).kind, "session")
        self.rollout("lead", message("FORBIDDEN"), cwd=str(self.private))
        self.assertEqual(list(stream), [])
        self.assertEqual(counts["changed_during_scan"], 1)

    def test_thread_settings_scope_uses_actual_workspace_not_sandbox_policy(self):
        def settings(path):
            return record("event_msg", type="thread_settings_applied", thread_settings={
                "cwd": str(path), "runtime_workspace_roots": [str(path)],
                "permission_profile": {"file_system": {"entries": [
                    {"path": {"type": "special", "value": {"kind": "root"}}, "access": "read"}]}},
            })
        self.rollout("ok", settings(self.work), message("local"))
        self.rollout("moved", message("FORBIDDEN"), settings(self.private))
        self.scan()
        self.assertEqual(self.counts, {"sessions": 1, "unknown_location": 1})
        self.assertEqual(self.data("metadata")[0]["payload"]["cwd"], str(self.work))

    def test_old_state_memory_and_missing_rollout(self):
        (self.home / "sqlite").mkdir()
        state = self.store("sqlite/state_5.sqlite", """
            CREATE TABLE threads(id PRIMARY KEY, cwd);
            CREATE TABLE stage1_outputs(thread_id PRIMARY KEY, raw_memory, rollout_summary);
            INSERT INTO stage1_outputs VALUES('old','notes','summary'),('missing','FORBIDDEN','FORBIDDEN');
            CREATE TABLE thread_goals(thread_id PRIMARY KEY, objective, status);
            INSERT INTO thread_goals VALUES('old','write tests','paused');
        """)
        state.executemany("INSERT INTO threads VALUES(?,?)", [(s, str(self.work)) for s in ("old", "missing")])
        state.commit()
        old = self.rollout("old")
        old.write_text(lines([{"id": "old", "timestamp": "earlier"}, {"type": "message", "role": "user",
                                                                      "content": "eligible"}]))
        self.scan()
        self.assertEqual(self.counts["missing_rollout"], 1)
        self.assertEqual(self.data("goal")[0]["objective"], "write tests")
        self.assertEqual(self.data("memory")[0]["raw_memory"], "notes")
        self.assertEqual(self.data("session")[0]["directory"], str(self.work))

    def test_future_store_and_rollout_do_not_look_absent(self):
        self.rollout("lead", message("visible"))
        self.store("memories_2.sqlite", """
            CREATE TABLE stage1_outputs(thread_id, raw_memory);
            INSERT INTO stage1_outputs VALUES('lead','FORBIDDEN');
        """)
        (self.home / "sessions/rollout-future.jsonl.gz").write_bytes(b"FORBIDDEN")
        self.scan()
        self.assertEqual(self.counts, {"sessions": 1, "unknown_memories_version": 1, "unsupported_rollout": 1})
        self.assertIn("visible", repr(self.data("message")))
        self.assertFalse(self.data("memory"))
        self.store("memories_1.sqlite", "CREATE TABLE stage1_outputs(thread_id, new_payload);")
        self.scan()
        self.assertEqual(self.counts["unsupported_memories_schema"], 1)
        self.store("state_6.sqlite", "CREATE TABLE threads(id, new_cwd);")
        self.rollout("new", message("FORBIDDEN"))
        self.assertEqual(self.scan(), 0)
        self.assertEqual(self.counts["unknown_state_version"], 1)

    def test_changed_worker_routing_blocks_rollouts_but_old_memory_schema_is_local(self):
        self.rollout("lead", message("visible"))
        db = self.store("state_5.sqlite", """
            CREATE TABLE threads(id PRIMARY KEY, cwd);
            CREATE TABLE stage1_outputs(thread_id, new_payload);
            INSERT INTO stage1_outputs VALUES('lead','FORBIDDEN');
        """)
        self.scan()
        self.assertEqual(self.counts, {"sessions": 1, "unsupported_memories_schema": 1})
        self.assertFalse(self.data("memory"))
        self.rollout("child", message("FORBIDDEN"))
        db.execute("CREATE TABLE thread_spawn_edges(child_thread_id, new_parent)")
        self.assertEqual(self.scan(), 0)
        self.assertEqual(self.counts, {"unsupported_state_schema": 1})

    def test_visible_summaries_and_inline_tool_failure(self):
        self.rollout("s",
            record("response_item", type="reasoning", summary=[{"type": "summary_text", "text": "plan"}],
                   content="FORBIDDEN", encrypted_content="FORBIDDEN"),
            record("event_msg", type="agent_reasoning_raw_content", text="FORBIDDEN"),
            record("compacted", message="short", replacement_history=[message("FORBIDDEN")]),
            record("response_item", type="compaction", encrypted_content="FORBIDDEN"),
            record("response_item", type="mcp_call", name="read", id="c", arguments={"path": "missing"},
                   error={"message": "not found"}, encrypted_content="FORBIDDEN"),
            record("unknown_provider", response="FORBIDDEN"))
        self.scan()
        self.assertEqual(self.counts, {"sessions": 1, "unreadable": 1})
        self.assertIn("plan", repr(self.data("thinking")))
        self.assertIn("short", repr(self.data("compaction")))
        self.assertEqual(self.data("tool_result")[0]["payload"]["error"]["message"], "not found")
        self.assertEqual(self.scan(), 0)

    @unittest.skipUnless(__import__("sys").platform == "linux", "Linux desktop policy")
    def test_all_work_masks_a_secret_field_in_a_json_result(self):
        self.scope = Scope(None, [], all_work=True)
        self.rollout("live",
            record("response_item", type="function_call", call_id="c1", name="shell", arguments='{"cmd":"status"}'),
            record("response_item", type="function_call_output", call_id="c1",
                   output='{"token":"FORBIDDEN","password":"FORBIDDEN","status":"kept"}'))
        self.scan()
        self.assertEqual(self.counts, {"sessions": 1, "masked_tool": 1})
        self.assertIn("kept", repr(self.data("tool_result")))
        self.assertNotIn("FORBIDDEN", repr(self.data("tool_result")))

    def test_all_work_masks_credentials_and_accepts_live_event_types(self):
        self.scope = Scope(None, [], all_work=True)
        self.rollout("live",
            record("response_item", type="additional_tools", id="at1", role="developer", tools=[]),
            record("response_item", type="configuration_update", reasoning={"effort": "high"}),
            record("event_msg", type="raw_response_completed", response={"raw": "FORBIDDEN"}),
            record("event_msg", type="item_completed", item={"type": "Extension", "id": "e1", "kind": "web.search"}),
            record("event_msg", type="item_completed", item={"type": "ImageView", "id": "i1", "path": "/tmp/a.png"}),
            record("response_item", type="function_call", call_id="c1", name="shell", arguments='{"cmd":"echo API_KEY=FORBIDDEN"}'),
            record("response_item", type="function_call_output", call_id="c1", output="done"))
        self.scan()
        self.assertEqual(self.counts, {"sessions": 1, "masked_tool": 1})
        self.assertEqual(len(self.data("tool_call")), 1)
        self.assertEqual(len(self.data("tool_result")), 1)
        self.assertTrue(self.data("tool_call")[0]["credential_masked"])
