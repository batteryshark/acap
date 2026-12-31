from collections import Counter
import json
import os
import re
import unittest
from unittest.mock import patch

from acap import archive
from acap.readers import claude
from acap.scope import Scope
from tests import alias, home


def write(path, *rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))


def message(cwd, content, role="user", sid="lead", message_extra=None, **extra):
    msg = dict(role=role, content=content)
    if message_extra:
        msg.update(message_extra)
    return dict(type=role, sessionId=sid, cwd=str(cwd), message=msg, **extra)


class Claude(unittest.TestCase):
    def setUp(self):
        self.home = home(self)
        self.work = self.home / "Projects/work"
        self.private = self.work / "private"
        self.private.mkdir(parents=True)
        alias(self.work / "alias", self.private)
        self.scope = Scope([self.work], [self.private])
        self.root = self.home / ".claude/projects"
        self.project = self.root / re.sub("[^a-zA-Z0-9]", "-", str(self.work))
        self.main = self.project / "lead.jsonl"
        self.workers = self.project / "lead/subagents"
        write(self.main, message(self.work, "main", uuid="first"))

    def scan(self, root=None, prior=None):
        self.counts = Counter()
        rows = list(claude.read(root or self.root, self.scope, self.counts, prior or set()))
        self.assertNotIn("FORBIDDEN", repr((rows, self.counts)))
        return rows

    @unittest.skipIf(os.name == "nt", "POSIX paths")
    def test_external_operands_do_not_admit_sessions_or_excluded_content(self):
        outside = self.home / "Library"
        def command(key, text):
            block = dict(type="tool_use", id=key, name="Bash", input={"command": text})
            return message(self.work, [block], "assistant", uuid=key)

        write(self.main, command("one", "ls ~/Library"),
              message(self.work, [dict(type="tool_result", tool_use_id="one", content="done")],
                      toolUseResult={"filePath": str(outside / "notes")}),
              command("two", "sqlite3 'file:$HOME/.local/db?mode=ro'"),
              command("link", "cat alias/FORBIDDEN"),
              command("excluded", "cat ~/Library/_planner/FORBIDDEN"),
              command("uri", "sqlite3 'file:$HOME/Library/%5fplanner/FORBIDDEN?mode=ro'"),
              command("icloud", "cat '~/Library/Mobile Documents/FORBIDDEN'"),
              command("secret", "password=FORBIDDEN"),
              command("relay", "echo ses_unknown FORBIDDEN"))
        write(self.workers / "agent-other.jsonl",
              message(outside, "FORBIDDEN", agentId="other"))
        with patch("sys.platform", "darwin"):
            self.scope = Scope([self.work], [self.private])
            self.assertFalse(any(r.kind.startswith("tool") for r in self.scan()))
            self.scope = Scope([self.work], [self.private], external_tools=True)
            self.assertFalse(self.scope.allows(str(outside)))
            self.assertEqual([r.data["call_id"] for r in self.scan() if r.kind.startswith("tool")],
                             ["one", "one", "two"])

    @unittest.skipIf(os.name == "nt", "POSIX paths")
    def test_stop_hook_without_rendered_message(self):
        hook = dict(type="hook_success", hookEvent="Stop", command="~/bin/check",
                    stdout="checked", exitCode=0, durationMs=23)
        row = dict(type="attachment", cwd=str(self.work), sessionId="lead", attachment=hook)
        write(self.main, row, dict(row, attachment=dict(hook, command="cat ~/_planner/FORBIDDEN")))
        with patch("sys.platform", "darwin"):
            self.scope = Scope([self.work], [self.private], external_tools=True)
            rows = self.scan()
        self.assertEqual([(r.kind, r.data["payload"]) for r in rows if "payload" in r.data],
                         [("metadata", hook)])
        self.assertEqual(self.counts["location"], 1)
        self.assertEqual(self.counts["unreadable"], 0)

    def test_revisions_order_and_projection(self):
        memory = self.project / "memory/MEMORY.md"
        memory.parent.mkdir()
        memory.write_text("a saved fact")
        tool = dict(type="tool_use", id="read", name="Read", input={"file_path": "gone.zip"})
        result = dict(type="tool_result", tool_use_id="read", is_error=True, content="missing")
        rows = [
            {"type": "api-request", "params": "FORBIDDEN"},
            message(self.work, [{"type": "image", "source": {
                "media_type": "image/png", "type": "base64", "data": "iVBORw0KGgo="}}]),
            message(self.work, [{"type": "thinking", "thinking": "visible thought", "signature": "FORBIDDEN"},
                                {"type": "redacted_thinking", "data": "FORBIDDEN"},
                                {"type": "text", "text": "visible"}], "assistant", uuid="explain",
                    message_extra={"usage": {"input_tokens": 100, "output_tokens": 42}}),
            message(self.work, [{"type": "thinking", "thinking": "summary", "signature": "FORBIDDEN"},
                                tool], "assistant", thinkingDisplay="summarized", uuid="call"),
            message(self.work, [result], uuid="answer", toolUseResult={"stderr": "full output"}),
            message(self.work / "next", "again", uuid="again"),
            message(self.work / "next", "again", uuid="again"),
            {"type": "system", "subtype": "api_error", "error": {"message": "offline",
                                                                  "response": "FORBIDDEN"}},
        ]
        write(self.main, *rows)
        data = self.scan()
        self.assertEqual(self.counts, {"sessions": 1})
        self.assertEqual([(r.kind, r.seq) for r in data], [
            ("project", -1), ("memory", -1), ("session", -1), ("media", 2),
            ("thinking", 3), ("message", 3), ("thinking", 4), ("tool_call", 4),
            ("tool_result", 5), ("message", 6), ("message", 7), ("error", 8)])
        self.assertEqual(data[2].data["directory"], str(self.work))
        self.assertEqual(data[4].data["payload"], {"type": "thinking_text", "text": "visible thought"})
        self.assertEqual(data[5].data["usage"], {"input_tokens": 100, "output_tokens": 42})
        self.assertEqual(data[6].data["payload"], {"type": "thinking_summary", "text": "summary"})
        self.assertIn("full output", repr(data[8]))
        self.assertEqual(data[7].data["call_id"], data[8].data["call_id"])
        self.assertEqual(data[8].data["payload"]["is_error"], True)
        with archive.writer(self.home / "store") as db:
            def capture():
                return archive.capture(db, "claude-cli", self.scan(), self.counts, location=str(self.root))["saved"]

            self.assertEqual(capture(), len(data))
            self.assertEqual(capture(), 0)
            result["content"] = "edited failure"
            write(self.main, *rows)
            self.assertEqual(capture(), 1)
            self.assertEqual(db.execute("SELECT rev FROM revisions WHERE kind='tool_result'").fetchall(),
                             [(1,), (2,)])
        self.assertNotIn(b"FORBIDDEN", (self.home / "store/archive.sqlite").read_bytes())

    def test_persisted_output_is_bound_to_session_and_screened(self):
        output = self.project / "lead/tool-results/abc123456.txt"
        output.parent.mkdir(parents=True)
        output.write_text("complete tool output")
        marker = f"<persisted-output>\nOutput too large (50 KB). Full output saved to: {output}\n"
        call = dict(type="tool_use", id="call", name="Bash", input={})
        result = dict(type="tool_result", tool_use_id="call", content=marker + "preview\n</persisted-output>")
        write(self.main, message(self.work, [call], "assistant"), message(self.work, [result]))
        self.assertIn("complete tool output", repr(self.scan()))
        self.assertEqual(self.counts, {"sessions": 1})
        output.write_text("password=FORBIDDEN")
        self.scan()
        self.assertEqual(self.counts["credential"], 1)
        outside = self.project / "other/tool-results" / output.name
        outside.parent.mkdir(parents=True)
        output.rename(outside)
        alias(output, outside)
        self.assertIn("preview", repr(self.scan()))
        self.assertEqual(self.counts["missing_output"], 1)
        write(self.main, message(self.work, [call], "assistant"),
              message(self.work, [dict(result, content="preview")], toolUseResult={"persistedOutputPath": str(outside)}))
        self.scan()
        self.assertEqual(self.counts["missing_output"], 1)

    def test_workflows_nested_workers_and_later_move(self):
        run = self.workers / "workflows/run"
        for folder in (run, self.workers):
            write(folder / "agent-a.jsonl", message(self.work, "prompt", agentId="a"))
        child = self.workers / "agent-b.jsonl"
        write(child, message(self.work / "nested", "child", agentId="b"))
        write(child.with_suffix(".meta.json"), {"parentAgentId": "a", "agentType": "research"})
        write(run / "agent-x.jsonl", message(self.work / "alias", "FORBIDDEN", agentId="x"))
        write(run / "journal.jsonl", {"type": "launched"},
              {"type": "result", "agentId": "a", "result": {"finding": "yes"}},
              {"type": "result", "agentId": "x", "result": "FORBIDDEN"})
        events = self.scan()
        self.assertEqual(self.counts["excluded_sessions"], 1)
        sessions = {e.session_id: e.data for e in events if e.kind == "session"}
        self.assertEqual(len(sessions), 4)
        child_id, = [s for s, d in sessions.items() if d.get("agentId") == "b"]
        parent = sessions[child_id]["parent_id"]
        self.assertEqual(sessions[parent]["parent_id"], "lead")
        result, = [e.data for e in events if e.kind == "workflow" and e.seq == 2]
        self.assertNotEqual(result["worker_id"], parent)
        self.assertEqual(sessions[result["worker_id"]]["workflow"], "run")
        write(child, message(self.work, "FORBIDDEN", agentId="b"),
              {"type": "relocated", "relocatedCwd": str(self.private)})
        self.scan(prior=set(sessions))
        self.assertEqual(self.counts["previously_saved_now_unavailable"], 1)
        self.assertEqual(self.counts["sessions"], 3)

    def test_workflow_aggregate_requires_all_contributors(self):
        run = self.workers / "workflows/run"
        write(run / "agent-a.jsonl", message(self.work, "worker", agentId="a"))
        write(run / "journal.jsonl", {"type": "launched"}, {"type": "started", "agentId": "a"},
              {"type": "result", "agentId": "a", "result": "finding"})
        summary = self.project / "lead/workflows/run.json"
        write(summary, {"runId": "run", "taskId": "w", "agentCount": 1, "summary": "combined"})
        write(self.main, message(self.work, "<task-notification><task-id>w</task-id>done</task-notification>"))
        rows = self.scan()
        self.assertIn("combined", repr(rows))
        self.assertIn("done", repr(rows))
        self.assertEqual(self.counts, {"sessions": 2})
        write(summary, {"runId": "run", "taskId": "w", "agentCount": 2, "summary": "FORBIDDEN"})
        self.assertNotIn("done", repr(self.scan()))
        self.assertEqual(self.counts["unresolved_workflow"], 1)

    def test_rejected_relay_and_call_result_pair(self):
        write(self.workers / "agent-x.jsonl", message(self.home, "FORBIDDEN", agentId="x"))
        write(self.main,
              message(self.work, "keep"),
              message(self.work, "FORBIDDEN", origin={"kind": "peer", "senderTaskId": "x"}),
              message(self.work, "FORBIDDEN", origin={"kind": "task-notification"}),
              message(self.work, "<task-notification><task-id>x</task-id>FORBIDDEN</task-notification>"),
              message(self.work, "FORBIDDEN", origin={"fromSession": "local_bad"}),
              message(self.work, [{"type": "tool_use", "name": "Read", "id": "t",
                                   "input": {"file_path": "alias/hidden"}}], "assistant"),
              message(self.work, [{"type": "tool_result", "tool_use_id": "t", "content": "FORBIDDEN"}]),
              message(self.work, [{"type": "tool_use", "name": "Agent", "id": "a", "input": {}}], "assistant"),
              message(self.work, [{"type": "tool_result", "tool_use_id": "a", "content": "FORBIDDEN"}],
                      toolUseResult={"agentId": "x"}),
              message(self.work, "password=FORBIDDEN"),
              message(self.work, [{"type": "image", "source": {"type": "url", "url": "FORBIDDEN"}}]))
        self.assertIn("keep", repr(self.scan()))
        self.assertEqual(self.counts["credential"], 1)
        self.assertGreaterEqual(self.counts["relay"], 5)
        self.assertEqual(self.counts["location"], 1)

    def test_excluded_parent_and_ambiguous_memory(self):
        memory = self.project / "memory/MEMORY.md"
        memory.parent.mkdir()
        memory.write_text("FORBIDDEN")
        write(self.project / "FORBIDDEN.jsonl", message(self.private, "FORBIDDEN", sid="FORBIDDEN"))
        write(self.project / "FORBIDDEN/subagents/agent-ok.jsonl",
              message(self.work, "FORBIDDEN", sid="FORBIDDEN", agentId="ok"),
              message(self.work, "independent", "assistant", sid="FORBIDDEN", agentId="ok"))
        write(self.project / "fork.jsonl", {"type": "derived-from", "sessions": [{"id": "FORBIDDEN"}]},
              message(self.work, "FORBIDDEN", sid="fork"))
        self.assertIn("independent", repr(self.scan()))
        self.assertEqual(self.counts["unresolved_memory"], 1)
        self.assertEqual(self.counts["unresolved_fork"], 1)

    def test_new_transcript_layout_holds_shared_memory(self):
        write(self.project / "agent-old.jsonl", message(self.work, "legacy", agentId="old"))
        write(self.workers / "agent-new.jsonl.zst", message(self.work, "FORBIDDEN", agentId="new"))
        memory = self.project / "memory/MEMORY.md"
        memory.parent.mkdir()
        memory.write_text("FORBIDDEN")
        events = self.scan()
        self.assertIn("legacy", repr(events))
        self.assertEqual(self.counts["unsupported_transcript"], 1)
        self.assertEqual(self.counts["unresolved_memory"], 1)

    def test_desktop_pointers_and_unrelated_cli_history(self):
        root = self.home / "Library/Application Support/Claude/claude-code-sessions"
        folder = root / "account/org"
        pointer = dict(recordKind="ccd", cliSessionId="lead", sessionId="local_a", cwd=str(self.work),
                       originCwd=str(self.work), title="desktop title", sessionSettings="FORBIDDEN")
        write(folder / "local_a.json", pointer)
        write(folder / "local_b.json", {**pointer, "sessionId": "local_b", "cliSessionId": "other",
                                        "originCwd": str(self.work / "alias"), "title": "FORBIDDEN"})
        write(self.project / "other.jsonl", message(self.work, "FORBIDDEN", sid="other"))
        write(self.project / "cli.jsonl", message(self.work, "FORBIDDEN", sid="cli"))
        write(self.workers / "agent-a.jsonl", message(self.work, "desk worker", agentId="a"))
        events = self.scan(root)
        self.assertIn("desktop title", repr(events))
        self.assertIn("desk worker", repr(events))
        self.assertEqual(self.counts, {"sessions": 2, "excluded_sessions": 1})
        memory = self.project / "memory/MEMORY.md"
        memory.parent.mkdir()
        memory.write_text("FORBIDDEN")
        self.scan(root)
        self.assertEqual(self.counts["unresolved_memory"], 1)
        self.main.unlink()
        self.scan(root, {"lead"})
        self.assertEqual(self.counts["unresolved_pointer"], 1)
        self.assertEqual(self.counts["previously_saved_now_unavailable"], 1)

    def test_malformed_tail_and_alias(self):
        (self.work / "not-a-transcript").write_text("FORBIDDEN")
        alias(self.project / "symlink.jsonl", self.work / "not-a-transcript")
        with self.main.open("ab") as f:
            f.write(b'FORBIDDEN\n{"type":"user"}\n')
            f.write(json.dumps(message(self.work, "after invalid")).encode() + b"\n")
            f.write(b'{"type":"FORBIDDEN')
        self.assertEqual([e.seq for e in self.scan() if e.kind == "message"], [1, 4])
        self.assertEqual(self.counts["partial_tail"], 1)
        self.assertEqual(self.counts["unreadable"], 2)
        self.assertEqual(self.counts["unsafe_file"], 1)

    @unittest.skipUnless(__import__("sys").platform == "linux", "Linux desktop policy")
    def test_all_work_masks_credentials_and_keeps_thinking_and_usage(self):
        self.scope = Scope(None, [], all_work=True)
        write(self.main,
              message(self.work, "run with password=FORBIDDEN and <task-notification><task-id>other</task-id></task-notification>"),
              message(self.work, [
                  {"type": "thinking", "thinking": "step by step thought", "signature": "FORBIDDEN"},
                  {"type": "text", "text": "done"},
              ], "assistant", thinkingDisplay="updates",
                  message_extra={"usage": {"input_tokens": 10, "output_tokens": 5}}))
        events = self.scan()
        self.assertEqual(self.counts, {"sessions": 1, "masked_message": 1})
        self.assertIn("step by step thought", repr(events))
        self.assertIn("input_tokens", repr(events))
        self.assertIn("credential_masked", repr(events))

    def test_stub_media_replaces_top_level_and_tool_result_base64(self):
        import base64
        from hashlib import sha256
        png = b"\x89PNG\r\n\x1a\nfake-viewport-frame"
        b64 = base64.b64encode(png).decode("ascii")
        self.scope = Scope([self.work], [], stub_media=True)
        write(self.main,
              message(self.work, [{"type": "image", "source": {
                  "type": "base64", "media_type": "image/png", "data": b64}}]),
              message(self.work, [{"type": "tool_use", "id": "call1", "name": "screenshot", "input": {}}], "assistant"),
              message(self.work, [{"type": "tool_result", "tool_use_id": "call1", "content": [
                  {"type": "text", "text": "captured"},
                  {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": b64}},
              ]}]))
        events = self.scan()
        self.assertEqual(self.counts, {"sessions": 1})
        serialized = json.dumps([e.data for e in events])
        self.assertNotIn(b64, serialized)
        self.assertIn(sha256(png).hexdigest(), serialized)
        media_ev = next(e for e in events if e.kind == "media")
        self.assertEqual(media_ev.data["payload"]["source"], {
            "type": "stub", "media_type": "image/png",
            "sha256": sha256(png).hexdigest(), "bytes": len(png),
        })
        tr_ev = next(e for e in events if e.kind == "tool_result")
        self.assertEqual(tr_ev.data["payload"]["content"][1]["source"]["type"], "stub")

    def test_known_subagent_sidecars_and_ds_store_are_not_gaps(self):
        (self.root / ".DS_Store").write_bytes(b"finder")
        (self.project / ".DS_Store").write_bytes(b"finder")
        self.workers.mkdir(parents=True, exist_ok=True)
        (self.workers / ".DS_Store").write_bytes(b"finder")
        (self.workers / "agent-a.prefix.json").write_text('{"v":1,"by":{},"outlines":{},"state":{}}')
        mc = self.workers / "model-calls"
        mc.mkdir()
        (mc / "req.jsonl.record").write_text('{"type":"attachment"}\n')
        wf = self.workers / "workflows/run1"
        wf.mkdir(parents=True)
        (wf / "agent-b.prefix.json").write_text('{"v":1,"by":{},"outlines":{},"state":{}}')
        self.scan()
        self.assertEqual(self.counts, {"sessions": 1})
