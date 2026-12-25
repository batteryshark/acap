"""A disposable OpenCode V2 project. The archive is read back with plain SQL."""
from contextlib import closing
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest
import zipfile

from tests import alias, home


CLI = [sys.executable, "-B", "-m", "acap"] if os.name == "nt" else [
    Path(__file__).resolve().parents[1] / "bin/acap"]


class Capture(unittest.TestCase):
    def setUp(self):
        self.home = home(self)
        self.work = self.home / "Projects" / "work"
        self.work.mkdir(parents=True)
        self.private = self.work / "private"
        self.private.mkdir()
        alias(self.work / "alias", self.private)
        self.store = self.home / "store"
        self.source = self.home / "opencode.db"
        self.settings = self.home / "config.toml"
        self.settings.write_text(f'''archive = "{self.store.as_posix()}"
source = "{self.source.as_posix()}"
roots = ["{self.work.as_posix()}"]
exclude = ["{self.private.as_posix()}"]
''')
        self.db = self.enterContext(closing(sqlite3.connect(self.source)))
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA wal_autocheckpoint=0;
            CREATE TABLE project(id PRIMARY KEY, worktree, name, vcs, time_created);
            CREATE TABLE session_v2(id PRIMARY KEY, project_id, directory, path DEFAULT '',
                parent_id, fork_session_id, workspace_id, title, version, agent, model, time_created);
            CREATE TABLE session_message(id PRIMARY KEY, session_id, seq, type, data, time_created);
            CREATE TABLE session_part(message_id, session_id, ordinal, type, call_id, data, time_created,
                PRIMARY KEY(message_id,ordinal));
            CREATE TABLE instruction_entry(session_id,key,value,removed,time_created);
        """)
        self.db.execute("INSERT INTO project VALUES('p',?,'demo','git',1)", (str(self.work),))
        self.session("lead", self.work, None)
        self.session("worker", self.work / "tests", "lead")
        self.message("worker", 2, "assistant", {"content": [], "agent": "build",
                                                "model": {"id": "test", "providerID": "fixture"}})
        self.zip = self.work / "sample.zip"
        with zipfile.ZipFile(self.zip, "w") as z:
            z.writestr("original", b"demo")
        self.tool = {"id": "call_1", "type": "tool", "name": "shell", "executed": False,
                     "time": {"created": 3, "ran": 4, "completed": 5},
                     "state": {"input": {"command": f"unzip -l {self.zip}"},
                               "status": "completed", "content": [{"type": "text", "text": "original"}]}}
        self.db.execute("INSERT INTO session_part VALUES('worker2','worker',0,'tool','call_1',?,3)",
                        (json.dumps(self.tool),))
        self.db.execute("""INSERT INTO instruction_entry VALUES(
            'lead','project.checkout','"working on demo"',0,1)""")

    def session(self, sid, directory, parent):
        self.db.execute("""INSERT INTO session_v2(id,project_id,directory,parent_id,title,version,
            time_created) VALUES(?,'p',?,?,?,'2.5.1',1)""", (sid, str(directory), parent, sid))

    def message(self, sid, seq, kind, data):
        data["time"] = {"created": 2}
        self.db.execute("INSERT INTO session_message VALUES(?,?,?,?,?,2)",
                        (sid + str(seq), sid, seq, kind, json.dumps(data)))

    def run_cli(self, *args, status=0):
        self.db.commit()
        run = subprocess.run([*CLI, "--config", self.settings, *args], capture_output=True, text=True)
        self.assertEqual(run.returncode, status, run.stderr + run.stdout)
        self.assertNotIn("FORBIDDEN", run.stderr + run.stdout)
        return json.loads(run.stdout)

    def test_exclude_alone_covers_other_projects_but_not_private_descendants(self):
        other = self.home / "Projects/another/nested"
        self.session("sibling", other, None)
        self.session("nested", self.private / "client/child", "lead")
        self.session("redirected", self.work / "alias/client", "lead")
        self.message("nested", 1, "user", {"text": "FORBIDDEN"})
        self.message("redirected", 1, "user", {"text": "FORBIDDEN"})
        self.settings.write_text("\n".join(line for line in self.settings.read_text().splitlines()
                                           if not line.startswith("roots =")))
        first = self.run_cli("capture")
        self.assertEqual(first["counts"], {"sessions": 3, "excluded_sessions": 2})
        self.assertEqual(self.run_cli("capture")["saved"], 0)
        with closing(sqlite3.connect(self.store / "archive.sqlite")) as db:
            self.assertEqual(set(db.execute("SELECT session_id FROM latest WHERE kind='session'")),
                             {("lead",), ("worker",), ("sibling",)})
            self.assertNotIn("FORBIDDEN", repr(list(db.iterdump())))

    def test_missing_or_empty_scope_cannot_start_a_capture(self):
        for scope in ("", "exclude = []", 'roots = []\nexclude = ["~/Projects/private"]'):
            with self.subTest(scope=scope):
                self.settings.write_text(f'archive = "{self.store.as_posix()}"\n{scope}\n')
                result = subprocess.run([*CLI, "--config", self.settings, "capture"], capture_output=True)
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"roots", result.stderr)
                self.assertFalse(self.store.exists())

    @unittest.skipUnless(sys.platform == "linux", "Linux desktop policy")
    def test_all_work_keeps_cross_project_calls_and_masks_credentials(self):
        self.settings.write_text(self.settings.read_text().split("roots =")[0]+"all_work = true\n")
        self.session("maintenance", self.home, None)
        self.message("maintenance", 1, "synthetic",
                     {"text": 'job started\n"password": "FORBIDDEN with spaces"\nfinished',
                      "metadata": {"source": "shell"}})
        self.tool["state"]["input"] = {"command": "cat /etc/os-release", "token": "FORBIDDEN"}
        self.tool["state"]["content"][0]["text"] = "ses_unrelated\npassword=FORBIDDEN\nDone"
        self.db.execute("UPDATE session_part SET data=?", (json.dumps(self.tool),))
        for i,name in enumerate(("openchamber_secret", "read"), 1):
            other = dict(self.tool, id=f"call_{i+1}", name=name)
            other["state"] = dict(self.tool["state"], input={"path": "FORBIDDEN" if name != "read" else "kept"})
            if name == "read":
                other["state"]["metadata"] = {"encrypted_content":"FORBIDDEN"}
            self.db.execute("INSERT INTO session_part VALUES('worker2','worker',?,'tool',?,?,3)",
                            (i,other["id"],json.dumps(other)))
        result = self.run_cli("capture")
        self.assertEqual(result["counts"], {"sessions": 3, "masked_tool": 2, "masked_message": 1, "credential": 1})
        with closing(sqlite3.connect(self.store / "archive.sqlite")) as db:
            rows = list(db.execute("SELECT data FROM latest WHERE kind LIKE 'tool_%'"))
            self.assertEqual(len(rows), 4)  # The one with encrypted content is saved without it.
            self.assertIn("/etc/os-release", repr(rows))
            self.assertIn("ses_unrelated", repr(rows))
            self.assertIn("Done", repr(rows))
            stored = repr(list(db.iterdump()))
            self.assertIn("finished", stored)
            self.assertIn("credential_masked", stored)
            self.assertNotIn("ORBIDDEN", stored)
            self.assertNotIn("with spaces", stored)
        self.assertEqual(self.run_cli("capture")["saved"], 0)

    @unittest.skipUnless(sys.platform == "linux", "Linux desktop policy")
    def test_all_work_keeps_a_prompt_and_title_that_mention_a_credential(self):
        self.settings.write_text(self.settings.read_text().split("roots =")[0]+"all_work = true\n")
        self.session("titled", self.work, None)
        self.db.execute("UPDATE session_v2 SET title='Rotate password: FORBIDDEN' WHERE id='titled'")
        text = b"harmless\napi_key = settings.api_key\npassword=FORBIDDEN\n"
        self.message("titled", 1, "user", {"text": "Look at this file", "files": [
            {"mime": "text/plain", "name": "a.py", "source": {"type": "inline"}, "data": base64.b64encode(text).decode()}]})
        self.assertEqual(self.run_cli("capture")["counts"], {"sessions": 3, "masked_message": 2})
        with closing(sqlite3.connect(self.store / "archive.sqlite")) as db:
            self.assertNotIn("FORBIDDEN", repr(list(db.iterdump())))
            session, = db.execute("SELECT data FROM latest WHERE kind='session' AND session_id='titled'").fetchone()
            self.assertIn("Rotate", session)
            prompt, = (d for d, in db.execute("SELECT data FROM latest WHERE session_id='titled'") if "Look at this file" in d)
            saved = base64.b64decode(json.loads(prompt)["payload"]["files"][0]["data"]).decode()
            self.assertIn("harmless", saved)
            self.assertNotIn("FORBIDDEN", saved)

    def test_queued_shell_event_is_not_a_delivered_message(self):
        self.db.execute("""CREATE TABLE session_inbox(id,session_id,type,payload,delivery,
                           wake_on_restart,enqueued_seq,time_created)""")
        for seq, source in enumerate(("shell", "unknown"), 1):
            body = {"text": "done" if seq == 1 else "FORBIDDEN", "metadata": {"source": source}}
            self.db.execute("""INSERT INTO session_inbox VALUES(
                ?,'worker','synthetic',?,'steer',0,?,3)""", (str(seq), json.dumps(body), seq))
        self.assertEqual(self.run_cli("capture", status=3)["counts"]["unsupported_session_inbox"], 1)
        with closing(sqlite3.connect(self.store / "archive.sqlite")) as db:
            self.assertEqual(db.execute("""SELECT kind,slot,seq FROM latest WHERE item_id='1'""")
                             .fetchall(), [("queued", "inbox", 1)])
            self.assertNotIn("FORBIDDEN", repr(list(db.iterdump())))

    def test_incremental_recovery(self):
        self.session("ses_FORBIDDEN", self.private, "lead")
        self.session("outside", self.work.parent / "work-other", "lead")
        self.session("alias", self.work / "alias", "lead")
        for sid in ("ses_FORBIDDEN", "outside", "alias"):
            self.message(sid, 1, "user", {"text": "FORBIDDEN"})
        first = self.run_cli("capture")
        self.assertEqual(first["counts"], {"sessions": 2, "excluded_sessions": 3})
        self.assertEqual(first["saved"], 7)
        self.zip.unlink()
        removed = self.run_cli("capture")["saved"]
        self.assertEqual(removed, 0)
        with zipfile.ZipFile(self.zip, "w") as z:
            z.writestr("FORBIDDEN", b"replacement")
        replaced = self.run_cli("capture")["saved"]
        self.assertEqual(replaced, 0)

        for seq in (4, 5, 8):
            self.message("lead", seq, "user", {"text": "try again"})
        self.tool["state"]["content"][0]["text"] = "original: missing fixture"
        self.db.execute("UPDATE session_part SET data=?", (json.dumps(self.tool),))
        changed = self.run_cli("capture")["saved"]
        self.assertEqual(changed, 4)
        self.assertEqual(self.run_cli("capture")["saved"], 0)
        target = self.home / "copy"
        self.assertEqual(self.run_cli("snapshot", target)["scan"], 5)
        copy = target / "archive.sqlite"
        self.assertNotIn(b"FORBIDDEN", copy.read_bytes())
        with closing(sqlite3.connect(copy.as_uri() + "?immutable=1", uri=True)) as db:
            worker, = db.execute("SELECT data FROM latest WHERE kind='session' AND session_id='worker'").fetchone()
            self.assertEqual(json.loads(worker)["parent_id"], "lead")
            self.assertEqual(json.loads(worker)["directory"], str(self.work / "tests"))
            self.assertEqual(db.execute("SELECT count(*) FROM latest WHERE kind='tool_call'").fetchone(), (1,))
            texts = db.execute("SELECT rev,data FROM revisions WHERE kind='tool_result' ORDER BY rev").fetchall()
            self.assertEqual([r for r, _ in texts], [1, 2])
            self.assertIn("original", texts[0][1])
            self.assertNotIn("missing fixture", texts[0][1])
            self.assertIn("missing fixture", texts[1][1])
            self.assertEqual(db.execute("SELECT count(*) FROM latest").fetchone(), (10,))
            if os.environ.get("ACAP_DEMO"):
                print("\nWhat did the OpenCode worker see in sample.zip?")
                print(f"  Delete the ZIP                          {removed} saved")
                print(f"  Put another ZIP at the same path        {replaced} saved")
                print(f"  Add 3 prompts and edit the tool result  {changed} saved")
                for rev, data in texts:
                    print(f"  Restored result v{rev}:", json.loads(data)["payload"]["content"][0]["text"])

    def test_reclassified_message_is_one_occurrence(self):
        self.run_cli("capture")
        raw, = self.db.execute("SELECT data FROM session_message").fetchone()
        failed = json.loads(raw)
        failed["error"] = {"type": "provider", "message": "interrupted"}
        for body in (json.dumps(failed), raw):
            self.db.execute("UPDATE session_message SET data=?", (body,))
            self.assertEqual(self.run_cli("capture")["saved"], 1)
        with closing(sqlite3.connect(self.store / "archive.sqlite")) as db:
            self.assertEqual(db.execute(
                "SELECT kind,rev FROM latest WHERE item_id='worker2' AND ordinal=-1"
            ).fetchall(), [("message", 3)])

    def test_changed_source_is_not_a_revision(self):
        self.run_cli("capture")
        alias = self.home / "another.db"
        with closing(sqlite3.connect(alias)) as other:
            self.db.backup(other)
        self.settings.write_text(self.settings.read_text().replace("opencode.db", "another.db"))
        result = subprocess.run([*CLI, "--config", self.settings, "capture"], capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"source path changed", result.stderr)

    def test_migration_keeps_v2_and_reports_other_layouts(self):
        self.db.executescript("""
            CREATE TABLE session_v3(id TEXT);
            INSERT INTO session_v3 VALUES('FORBIDDEN');
            CREATE TABLE message(id TEXT);
            INSERT INTO message VALUES('FORBIDDEN');
            UPDATE session_v2 SET version='3.0.0';
        """)
        first = self.run_cli("capture", status=3)
        self.assertEqual(first["saved"], 7)
        self.assertEqual(first["counts"], {"sessions": 2, "unknown_opencode_layout": 1, "legacy_history": 1})
        self.assertEqual(self.run_cli("capture", status=3)["saved"], 0)
        self.db.execute("ALTER TABLE session_part RENAME COLUMN data TO new_data")
        changed = self.run_cli("capture", status=3)
        self.assertEqual(changed["counts"]["unsupported_opencode_schema"], 1)
        self.assertEqual(changed["saved"], 0)
        self.assertNotIn(b"FORBIDDEN", (self.store / "archive.sqlite").read_bytes())

    def test_unavailable_source_does_not_block_another(self):
        config = self.settings.read_text().replace(f'source = "{self.source.as_posix()}"\n', "")
        self.settings.write_text(config + f'''[sources]
claude-cli = "{self.home.as_posix()}/missing"
opencode = "{self.source.as_posix()}"
''')
        saved = self.run_cli("capture", status=1)
        self.assertEqual((saved["source"], saved["saved"]), ("opencode", 7))
        failed, finished = self.run_cli("status")
        self.assertEqual(failed["source"], "claude-cli")
        self.assertIsNone(failed["finished"])
        self.assertTrue(finished["finished"])
        saved_copy = self.run_cli("snapshot", self.home / "snapshot")
        self.assertEqual(saved_copy["sources"], [failed, finished])

    def test_only_native_spool_files_are_read(self):
        spool = self.source.parent / "tool-output"
        spool.mkdir()
        output = spool / "tool_7"
        output.write_text("unabridged output")
        self.tool["state"]["metadata"] = {"truncated": True, "outputPath": str(output)}
        self.db.execute("UPDATE session_part SET data=?", (json.dumps(self.tool),))
        self.run_cli("capture")
        output.unlink()
        unrelated = self.work / "file"
        unrelated.write_text("FORBIDDEN")
        alias(output, unrelated)
        self.assertEqual(self.run_cli("capture", status=3)["counts"]["missing_output"], 1)
        contents = (self.store / "archive.sqlite").read_bytes()
        self.assertIn(b"unabridged output", contents)
        self.assertNotIn(b"FORBIDDEN", contents)

    def test_linked_media_and_instruction_state(self):
        self.db.executescript("""
            CREATE TABLE blob(hash PRIMARY KEY, mime, bytes, data);
            CREATE TABLE blob_ref(session_id,message_id,hash,seq);
            CREATE TABLE instruction_state(session_id,initial_values,current_values);
            CREATE TABLE instruction_blob(hash PRIMARY KEY,value);
            INSERT INTO instruction_state VALUES('worker','{"core/instructions":"one"}',
                                                       '{"core/instructions":"one"}');
        """)
        body = b"recorded attachment"
        digest = sha256(body).hexdigest()
        self.db.execute("INSERT INTO blob_ref VALUES('worker','worker2',?,2)", (digest,))
        self.db.execute("INSERT INTO blob VALUES(?,'image/png',?,?)", (digest, len(body), body))
        entries = [{"path": str(self.work / "instructions"), "content": "keep a ledger"},
                   {"path": str(self.private / "other"), "content": "FORBIDDEN"}]
        self.db.execute("INSERT INTO instruction_blob VALUES('one',?)", (json.dumps(entries),))
        self.assertEqual(self.run_cli("capture", status=3)["counts"]["instruction_location"], 1)
        self.assertEqual(self.run_cli("capture", status=3)["saved"], 0)
        archive = self.store / "archive.sqlite"
        self.assertIn(b"keep a ledger", archive.read_bytes())
        self.assertNotIn(b"FORBIDDEN", archive.read_bytes())
        with closing(sqlite3.connect(archive)) as db:
            media, = db.execute("SELECT data FROM latest WHERE kind='media'").fetchone()
            self.assertEqual(base64.b64decode(json.loads(media)["base64"]), body)

    def test_disk_media_requires_native_link_and_matching_digest(self):
        self.db.executescript("""
            CREATE TABLE blob_v2(id PRIMARY KEY,session_id,hash,mime,bytes);
            CREATE TABLE blob_ref_v2(session_id,message_id,blob_id,seq);
            INSERT INTO blob_ref_v2 VALUES('lead','lead1','b',1);
        """)
        body = b"attachment"
        digest = sha256(body).hexdigest()
        self.db.execute("INSERT INTO blob_v2 VALUES('b','lead',?,'image/png',?)", (digest, len(body)))
        self.message("lead", 1, "user", {"text": "see image", "files": [
            {"source": {"type": "inline"}, "mime": "image/png", "uri": "media:" + digest}]})
        file = self.home / "blobs" / digest
        file.parent.mkdir()
        file.write_bytes(body)
        self.run_cli("capture")
        file.write_bytes(b"FORBIDDEN!")
        self.assertEqual(self.run_cli("capture", status=3)["counts"]["unresolved_media"], 1)
        with closing(sqlite3.connect(self.store / "archive.sqlite")) as db:
            media, = db.execute("SELECT data FROM revisions WHERE kind='media'").fetchone()
            self.assertEqual(base64.b64decode(json.loads(media)["base64"]), body)

    def test_switch_does_not_relocate_earlier_tool_arguments(self):
        start = self.work / "first"
        start.mkdir()
        alias(start / "alias", self.private)
        self.tool["state"]["input"] = {"path": "alias/file"}
        self.tool["state"]["content"][0]["text"] = "FORBIDDEN"
        self.db.execute("UPDATE session_part SET data=?", (json.dumps(self.tool),))
        self.message("worker", 3, "location-switched", {
            "previous": {"directory": str(start)}, "location": {"directory": str(self.work / "tests")}})
        self.assertEqual(self.run_cli("capture", status=3)["counts"]["location"], 1)
        with closing(sqlite3.connect(self.store / "archive.sqlite")) as db:
            row, = db.execute("SELECT data FROM latest WHERE kind='session' AND session_id='worker'").fetchone()
            self.assertEqual(json.loads(row)["directory"], str(start))
            self.assertNotIn("FORBIDDEN", repr(list(db.iterdump())))

    def test_text_attachment_is_screened_and_unlinked_media_is_reported(self):
        secret = base64.b64encode(b"API_KEY=FORBIDDEN").decode()
        self.message("lead", 1, "user", {"text": "attached", "files": [
            {"mime": "text/plain", "source": {"type": "inline"}, "data": secret}]})
        self.message("lead", 2, "user", {"text": "another", "files": [
            {"mime": "image/png", "source": {"type": "inline"}, "uri": "media:" + "0" * 64}]})
        counts = self.run_cli("capture", status=3)["counts"]
        self.assertEqual(counts, {"sessions": 2, "credential": 1, "missing_attachment": 1})
        self.assertNotIn(secret.encode(), (self.store / "archive.sqlite").read_bytes())

    def test_later_hold_does_not_erase_worker_or_block_lead(self):
        self.run_cli("capture")
        self.message("worker", 4, "location-switched", {"location": {"directory": str(self.private)}})
        self.message("worker", 5, "user", {"text": "FORBIDDEN"})
        self.message("lead", 4, "user", {"text": "next turn"})
        result = self.run_cli("capture", status=3)
        self.assertEqual(result["saved"], 1)
        self.assertEqual(result["counts"]["previously_saved_now_unavailable"], 1)
        contents = (self.store / "archive.sqlite").read_bytes()
        self.assertNotIn(b"FORBIDDEN", contents)
        self.assertIn(b"original", contents)
        self.assertIn(b"next turn", contents)

    def test_tool_alias_and_opaque_reasoning(self):
        (self.work / "tests").mkdir()
        alias(self.work / "tests" / "alias", self.private)
        self.tool["state"]["input"] = {"path": "alias/hidden"}
        self.tool["state"]["content"][0]["text"] = "FORBIDDEN"
        self.db.execute("UPDATE session_part SET data=?", (json.dumps(self.tool),))
        reasoning = {"type": "reasoning", "text": "visible summary",
                     "native": {"reasoningEncryptedContent": "FORBIDDEN"}}
        self.db.execute("INSERT INTO session_part VALUES('worker2','worker',1,'reasoning',NULL,?,4)",
                        (json.dumps(reasoning),))
        self.assertEqual(self.run_cli("capture", status=3)["gaps"], 1)
        contents = (self.store / "archive.sqlite").read_bytes()
        self.assertNotIn(b"FORBIDDEN", contents)
        self.assertIn(b"visible summary", contents)

    def test_inline_parts_obey_the_same_scope_and_revision_rules(self):
        self.db.execute("DELETE FROM session_part")
        data = {"model": {"id": "demo", "providerID": "local"}, "agent": "build",
                "providerState": {"raw": "FORBIDDEN"}, "time": {"created": 2},
                "content": [
                    {"type": "reasoning", "text": "visible summary",
                     "state": {"reasoningEncryptedContent": "FORBIDDEN"}},
                    dict(self.tool, providerState={"raw": "FORBIDDEN"}),
                    dict(self.tool, name="openchamber_secret", id="FORBIDDEN"),
                    {"type": "text", "text": "done", "state": {"phase": "final_answer"}},
                ]}
        for text in ("original", "corrected"):
            self.tool["state"]["content"][0]["text"] = text
            self.db.execute("UPDATE session_message SET data=?", (json.dumps(data),))
            result = self.run_cli("capture", status=3)
            self.assertEqual(result["gaps"], 1)
        self.assertEqual(result["saved"], 1)
        self.assertEqual(self.run_cli("capture", status=3)["saved"], 0)
        with closing(sqlite3.connect(self.store / "archive.sqlite")) as db:
            rows = db.execute("SELECT ordinal,kind,rev,data FROM revisions WHERE item_id='worker2'").fetchall()
        self.assertNotIn("FORBIDDEN", repr(rows))
        self.assertIn("visible summary", repr(rows))
        self.assertIn("final_answer", repr(rows))
        self.assertEqual(sorted(r[:3] for r in rows if r[1].startswith("tool_")),
                         [(1, "tool_call", 1), (1, "tool_result", 1), (1, "tool_result", 2)])

    def test_relay_secret_and_bad_row_stay_local(self):
        self.session("outside", self.private, "lead")
        self.message("lead", 1, "synthetic", {
            "metadata": {"source": "subagent", "childID": "outside"}, "text": "FORBIDDEN"})
        self.message("lead", 2, "user", {"text": "API_KEY=FORBIDDEN"})
        self.message("lead", 3, "user", {"text": "allowed"})
        self.message("lead", 4, "user", {"text": "FORBIDDEN", "metadata": {"cwd": str(self.home)}})
        self.db.execute("INSERT INTO session_message VALUES('bad','lead',5,'user','FORBIDDEN',1)")
        self.db.execute("""INSERT INTO session_part VALUES('lead1','lead',0,'text',NULL,
            '{"type":"text","text":"FORBIDDEN"}',3)""")
        result = self.run_cli("capture", status=3)
        self.assertEqual(result["gaps"], 4)
        self.assertEqual(result["saved"], 9)  # One is a note that lead5 couldn't be read, without its content.
        self.assertEqual(result["counts"]["location"], 1)
        contents = (self.store / "archive.sqlite").read_bytes()
        self.assertIn(b"allowed", contents)
        self.assertNotIn(b"FORBIDDEN", contents)
        if os.environ.get("ACAP_DEMO"):
            print(f"\nScan with gaps (exit 3): {result['saved']} saved")
            for key, count in result["counts"].items():
                if key not in ("sessions", "excluded_sessions"):
                    print(f"  {key:22}  {count} held")

    def test_failed_worker_tool_is_queryable(self):
        state = self.tool["state"]
        del state["content"]
        state.update(status="error", error={"type": "tool.execution", "message": "archive missing",
                                            "response": {"body": "FORBIDDEN"}})
        self.db.execute("UPDATE session_part SET data=?", (json.dumps(self.tool),))
        self.run_cli("capture")
        copy = self.home / "recovery"
        self.run_cli("snapshot", copy)
        path = copy / "archive.sqlite"
        self.assertNotIn(b"FORBIDDEN", path.read_bytes())
        with closing(sqlite3.connect(path.as_uri() + "?immutable=1", uri=True)) as db:
            rows = db.execute("""
                SELECT json_extract(s.data,'$.parent_id'), json_extract(s.data,'$.directory'),
                       json_extract(c.data,'$.payload.name'), json_extract(r.data,'$.payload.error.message')
                FROM latest c JOIN latest r USING(source,session_id,item_id,ordinal)
                JOIN latest s USING(source,session_id)
                WHERE s.kind='session' AND c.kind='tool_call' AND r.kind='tool_result'
            """).fetchall()
            self.assertEqual(rows, [("lead", str(self.work / "tests"), "shell", "archive missing")])
            if os.environ.get("ACAP_DEMO"):
                print(f"  Restored worker failure: {rows[0][2]}: {rows[0][3]}")

    def test_reverted_edit_and_new_worker(self):
        self.run_cli("capture")
        self.session("nested", self.work / "nested", "worker")
        self.message("nested", 3, "user", {"text": "new"})
        self.assertEqual(self.run_cli("capture")["saved"], 2)
        for text in ("revised", "original"):
            self.tool["state"]["content"][0]["text"] = text
            self.db.execute("UPDATE session_part SET data=?", (json.dumps(self.tool),))
            self.assertEqual(self.run_cli("capture")["saved"], 1)
        with closing(sqlite3.connect(self.store / "archive.sqlite")) as db:
            self.assertEqual(db.execute("SELECT rev FROM latest WHERE kind='tool_result'").fetchall(), [(3,)])
