import unittest

from acap.readers.opencode_events import decode


def message(kind, **data):
    event, = decode("session_message", kind, {"time": {"created": 1}, **data})
    return event


def tool(state, **times):
    return decode("session_part", "tool", {
        "type": "tool", "id": "call_1", "name": "read", "executed": False,
        "time": {"created": 1, **times}, "state": state, "native": {"itemId": "opaque"},
    })


class EventTests(unittest.TestCase):
    def test_prompt_and_inline_attachment(self):
        files = [{"data": "YWJj", "mime": "text/plain", "name": "notes",
                  "source": {"type": "inline"}}]
        kind, prompt = message("user", text="", files=files)
        self.assertEqual(kind, "message")
        self.assertEqual(prompt["files"], files)

    def test_assistant_parts_and_imported_text(self):
        model = {"providerID": "local", "id": "fixture"}
        text = {"type": "text", "text": "Done.", "native": {"phase": "final_answer"}}
        reasoning = {"type": "reasoning", "text": "Check the index.",
                     "native": {"reasoningEncryptedContent": "opaque"}}
        kind, header = message("assistant", model=model, agent="build", content=[],
                               native={"responseId": "opaque"}, finish="stop")
        self.assertEqual((kind, header["model"]), ("message", model))
        self.assertNotIn("native", header)
        # OpenCode 2.6 also names the login it used. That identifies an account, not the work.
        self.assertEqual(message("assistant", model=model, agent="build", content=[], finish="stop",
                                 credentialID="cred_fixture"), (kind, header))
        kind, summary = message("compaction", reason="auto", status="completed", summary="So far.",
                                credentialID="cred_fixture")
        self.assertEqual((kind, summary["summary"]), ("compaction", "So far."))
        self.assertNotIn("credentialID", summary)
        visible = {"type": "reasoning", "text": "Check the index."}
        self.assertEqual(list(decode("session_part", "reasoning", reasoning)),
                         [("thinking", visible)])
        reply, = decode("session_part", "text", text)
        self.assertEqual(reply, ("message", {"type": "text", "text": "Done.",
                                             "phase": "final_answer"}))
        _, imported = message("assistant", model=model, agent="build", content=[reasoning, text])
        self.assertEqual(imported["content"], [visible, reply[1]])
        self.assertIn("native", reasoning)

    def test_only_result_revises_when_output_changes(self):
        args = {"path": "/gone/example.zip", "options": {"offset": 10}}
        content = [{"type": "text", "text": "First entry"},
                   {"type": "file", "uri": "data:image/png;base64,YWJj", "mime": "image/png"}]
        state = {"status": "completed", "input": args, "content": content,
                 "metadata": {"truncated": True, "outputPath": "/gone/full"}}
        first = dict(tool(state, ran=2, completed=3))
        edited = dict(tool({**state, "content": content[:1]}, ran=2, completed=4))
        self.assertEqual(first["tool_call"], edited["tool_call"])
        self.assertEqual(first["tool_call"]["input"], args)
        self.assertNotIn("content", first["tool_call"])
        self.assertNotIn("input", first["tool_result"])
        self.assertEqual(first["tool_result"]["content"], content)
        self.assertEqual(first["tool_result"]["metadata"], state["metadata"])
        self.assertNotEqual(first["tool_result"], edited["tool_result"])
        self.assertNotIn("opaque", repr(first))

    def test_progress_then_failure(self):
        error = {"type": "tool.execution", "message": "Gone", "status": 404,
                 "response": {"body": "opaque"}}
        running = dict(tool({"status": "running", "input": {}, "metadata": {}}, ran=2))
        failed = dict(tool({"status": "error", "input": {}, "error": error}, ran=2, completed=3))
        self.assertEqual(running["tool_call"], failed["tool_call"])
        self.assertEqual(running["tool_result"]["status"], "running")
        self.assertEqual(failed["tool_result"]["error"],
                         {"type": "tool.execution", "message": "Gone", "status": 404})
        kind, idle = message("idle", outcome="failed", error=error)
        self.assertEqual(kind, "error")
        self.assertEqual(idle["error"], failed["tool_result"]["error"])

    def test_compaction_and_worker_notice(self):
        kind, compact = message("compaction", status="completed", reason="auto",
                                summary="Done.", metadata={"keepID": "msg_2"})
        self.assertEqual((kind, compact["summary"]), ("compaction", "Done."))
        self.assertEqual(compact["metadata"]["keepID"], "msg_2")
        _, notice = message("synthetic", text="Done.", metadata={"childID": "ses_worker"})
        self.assertEqual(notice["metadata"]["childID"], "ses_worker")

    def test_bad_rows_raise_before_yielding_any_evidence(self):
        for events in (
            decode("other", "text", {"type": "text", "text": "x"}),
            decode("session_part", "text", {"type": "reasoning", "text": "x"}),
            decode("session_part", "text", {"type": "text", "text": None}),
            decode("session_message", "user", {"time": {"created": 1}, "files": []}),
            decode("session_message", "future", {"time": {"created": 1}}),
            tool({"status": "unknown", "input": {}}),
            tool({"status": "completed", "input": {}, "content": [{"type": "future"}]}),
            tool({"status": "error", "input": {}, "error": {}}),
        ):
            with self.assertRaises(ValueError):
                next(events)
