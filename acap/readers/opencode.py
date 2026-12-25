"""OpenCode session_v2. Verified 2026-12-18 with Linux builds 2.5.1 and 2.6.3.

The session's version describes a client, not the database. Keep this
decoder for V2 rows even if a later migration leaves other layouts beside it.
"""
import base64
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3

from ..archive import Event
from ..scope import hold, mask_credentials
from . import opencode_events
from .streams import native_bytes


V2 = {
    "session_v2": "id directory path project_id workspace_id parent_id fork_session_id title version agent model time_created",
    "project": "id worktree name vcs time_created",
    "session_message": "session_id id seq type time_created data",
    "session_part": "session_id message_id ordinal type call_id time_created data",
}


def locations(db, scope, counts, prior):
    allowed = {}
    for row in db.execute("""
        SELECT s.id, s.directory, s.path, s.project_id, s.workspace_id,
               s.parent_id, s.fork_session_id, p.worktree
        FROM session_v2 s LEFT JOIN project p ON p.id=s.project_id
    """):
        sid = row["id"]
        if not sid or not row["worktree"] or row["workspace_id"]:
            counts["unknown_location"] += 1
            continue
        directory = row["directory"]
        if not scope.allows(directory):
            counts["excluded_sessions"] += 1
            continue
        # OpenCode uses '/' for the shared, non-repository project.
        global_project = row["project_id"] == "global" and row["worktree"] == "/"
        if not global_project and not scope.allows(row["worktree"]):
            counts["excluded_sessions"] += 1
            continue
        if row["path"] and not scope.allows(str(Path(directory) / row["path"])):
            counts["unknown_location"] += 1
            continue
        allowed[sid] = dict(row)

    # Later messages can have run elsewhere. A current directory alone is
    # insufficient when a session carries an explicit location history.
    for row in db.execute("""SELECT session_id, data FROM session_message
                             WHERE type='location-switched' ORDER BY session_id, seq"""):
        sid = row["session_id"]
        if sid not in allowed:
            continue
        try:
            switch = json.loads(row["data"])
            paths = [switch["location"]["directory"]]
            if "previous" in switch:
                paths.append(switch["previous"]["directory"])
            if all(scope.allows(p) for p in paths):
                allowed[sid].setdefault("start", paths[-1] if "previous" in switch else None)
                continue
        except (ValueError, TypeError, KeyError, RecursionError):
            pass
        del allowed[sid]
        counts["unknown_location"] += 1

    # Forks can replay a prefix. Ordinary workers qualify independently.
    while missing := [s for s, row in allowed.items()
                      if row["fork_session_id"] and row["fork_session_id"] not in allowed]:
        for sid in missing:
            del allowed[sid]
            counts["unresolved_fork"] += 1
    if missing := prior - allowed.keys():
        counts["previously_saved_now_unavailable"] = len(missing)
    return allowed


def tool_output(root, name):
    # Only OpenCode's own output spool. Never follow arbitrary tool arguments.
    path = Path(name)
    if path.parent != root / "tool-output" or not re.fullmatch(r"tool_[\w-]+", path.name):
        raise ValueError("not an OpenCode output")
    return native_bytes(path).decode()


def decode_row(row, scope, allowed, counts, root, directory, *, data=None):
    table = row["origin"]
    try:
        if data is None:
            data = json.loads(row["data"])
        if not isinstance(data, dict):
            raise ValueError
        if data.get("name") == "openchamber_secret":
            counts["credential"] += 1
            return
        metadata = data.get("metadata") or {}
        if not scope.all_work and row["type"] == "synthetic" and metadata.get("source") in (
            "subagent", "openchamber-session", "openchamber-operator-child"
        ) and not any(metadata.get(k) in allowed for k in ("childID", "sessionID", "parentSessionID")):
            counts["relay"] += 1
            return
        if not scope.all_work and data.get("name") == "subagent":
            state = data["state"]
            if state["status"] == "completed" and not state.get("metadata", {}).get("sessionID"):
                counts["relay"] += 1
                return
        decoded = list(opencode_events.decode(table, row["type"], data))
        if not decoded:
            raise ValueError
        masked = False
        for kind, payload in decoded:
            policy = scope.tools if kind in ("tool_call", "tool_result") else scope
            reason = hold(payload, policy, allowed, directory)
            if scope.all_work and reason == "credential":
                for key in ("input", "content", "metadata", "error", "text", "description", "summary", "files"):
                    if key in payload:
                        payload[key] = mask_credentials(payload[key])
                masked = True
                reason = hold(payload, policy, allowed, directory)
            if reason:
                counts[reason] += 1
                return
        metadata = data.get("state", {}).get("metadata", {})
        if metadata.get("outputPath"):
            try:
                output = tool_output(root, metadata["outputPath"])
            except (OSError, ValueError, TypeError, RuntimeError):
                counts["missing_output"] += 1
            else:
                reason = hold(output, scope, allowed, directory)
                if scope.all_work and reason == "credential":
                    output = mask_credentials(output)
                    masked = True
                    reason = hold(output, scope, allowed, directory)
                if reason:
                    counts[reason] += 1
                    return
                decoded[-1][1]["full_output"] = output
        elif metadata.get("truncated"):
            counts["truncated"] += 1
        if masked:
            counts["masked_tool" if row["type"] == "tool" else "masked_message"] += 1
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        counts["unreadable"] += 1
        return

    records = []
    for kind, payload in decoded:
        detail = {"type": row["type"], "created": row["time_created"], "payload": payload}
        if masked:
            detail["credential_masked"] = True
        if row["call_id"]:
            detail["call_id"] = row["call_id"]
        slot = "result" if kind == "tool_result" else ""
        records.append(Event(row["session_id"], row["id"], row["ordinal"], kind, row["seq"], detail, slot))
    return records


def attachments(db, root, message, tables, mixed, counts):
    sid, mid = message["session_id"], message["id"]
    # Only native message links authorize bytes. session_asset also indexes
    # ordinary worktree paths, which must never be fetched.
    seen = set()
    if {"blob_ref", "blob"} <= tables:
        for digest, mime, size, body in db.execute("""
            SELECT r.hash, b.mime, b.bytes, b.data FROM blob_ref r
            LEFT JOIN blob b ON r.hash=b.hash WHERE r.session_id=? AND r.message_id=?
            ORDER BY r.seq,r.hash
        """, (sid, mid)):
            if (mixed or not isinstance(body, bytes) or len(body) != size or not isinstance(mime, str)
                    or not mime.startswith(("image/", "audio/", "video/", "application/pdf"))
                    or sha256(body).hexdigest() != digest):
                counts["unresolved_media"] += 1
                continue
            seen.add(digest)
            yield digest, mime, body
    if {"blob_ref_v2", "blob_v2"} <= tables:
        for digest, mime, size in db.execute("""
            SELECT b.hash,b.mime,b.bytes FROM blob_ref_v2 r
            LEFT JOIN blob_v2 b ON b.id=r.blob_id WHERE r.session_id=? AND r.message_id=?
            ORDER BY r.seq,r.blob_id
        """, (sid, mid)):
            if digest in seen:
                continue
            try:
                if (mixed or not re.fullmatch("[0-9a-f]{64}", digest)
                        or not mime.startswith(("image/", "audio/", "video/", "application/pdf"))):
                    raise ValueError
                body = native_bytes(root / "blobs" / digest)
                if len(body) != size or sha256(body).hexdigest() != digest:
                    raise ValueError
            except (OSError, ValueError, TypeError, AttributeError, RuntimeError):
                counts["unresolved_media"] += 1
                continue
            seen.add(digest)
            yield digest, mime, body


def inline_parts(message, content):
    # Mac 2026-12-19: builds 2.0.23–2.2.5 stored ordered parts in the
    # assistant row. Provider replay was called state (text) or providerState.
    for ordinal, part in enumerate(content):
        if not isinstance(part, dict):
            yield None, None
            continue
        part = part.copy()
        kind = part.get("type")
        if kind in ("reasoning", "text") and "state" in part and "native" not in part:
            part["native"] = part.pop("state")
        if kind == "tool":
            part.pop("providerState", None)
        row = dict(message, origin="session_part", type=kind, ordinal=ordinal,
                   call_id=part.get("id") if kind == "tool" else None)
        yield row, part


def conversation(db, sid, scope, allowed, counts, root, tables):
    # Parts can change with no change to the session or message timestamp.
    messages = db.execute("""
        SELECT 'session_message' AS origin, session_id, id, seq, -1 AS ordinal,
               type, NULL AS call_id, time_created, data
        FROM session_message WHERE session_id=? ORDER BY seq
    """, (sid,))
    directory = allowed[sid].get("start", allowed[sid]["directory"])
    for message in messages:
        if message["type"] == "location-switched":
            # Already validated under the same SQLite read transaction.
            directory = json.loads(message["data"])["location"]["directory"]
        data = None
        inline = []
        if message["type"] == "assistant":
            try:
                data = json.loads(message["data"])
            except (ValueError, TypeError, RecursionError):
                counts["unreadable"] += 1
                continue
            if isinstance(data, dict):
                data.pop("providerState", None)
                if isinstance(data.get("content"), list) and data["content"]:
                    inline = data["content"]
                    data["content"] = []
        # Parts inherit their message's provenance, including a denied relay.
        header = decode_row(message, scope, allowed, counts, root, directory, data=data)
        if not header:
            continue
        rows = db.execute("""
            SELECT 'session_part' AS origin, session_id, message_id AS id,
                   ? AS seq, ordinal, type, call_id, time_created, data
            FROM session_part WHERE session_id=? AND message_id=? ORDER BY ordinal
        """, (message["seq"], sid, message["id"]))
        if inline and rows.fetchone() is not None:
            counts["ambiguous_parts"] += 1
            continue
        yield from header
        mixed = False
        parts = inline_parts(message, inline) if inline else ((row, None) for row in rows)
        for part, content in parts:
            if part is None:
                counts["unreadable"] += 1
                mixed = True
                continue
            records = decode_row(part, scope, allowed, counts, root, directory, data=content)
            if records:
                yield from records
            else:
                mixed = True

        expected = {file["uri"] for file in header[0].data["payload"].get("files", []) if "uri" in file}
        for digest, mime, body in attachments(db, root, message, tables, mixed, counts):
            expected.discard("media:" + digest)
            if scope.stub_media:
                payload = {"mime": mime, "sha256": sha256(body).hexdigest(), "bytes": len(body)}
            else:
                payload = {"mime": mime, "base64": base64.b64encode(body).decode("ascii")}
            yield Event(sid, message["id"], -1, "media", message["seq"], payload, "attachment:" + digest)
        if expected:
            counts["missing_attachment"] += len(expected)


def instructions(db, sid, scope, allowed, counts):
    # V2's initial and current maps point to shared blobs. Resolve only the
    # project instruction list for this session, not global environment data.
    row = db.execute("SELECT initial_values,current_values FROM instruction_state WHERE session_id=?",
                     (sid,)).fetchone()
    if not row:
        return
    seen = set()
    for position, values in (("current", row["current_values"]), ("initial", row["initial_values"])):
        try:
            key = json.loads(values).get("core/instructions")
            if not key or key in seen:
                continue
            seen.add(key)
            blob, = db.execute("SELECT value FROM instruction_blob WHERE hash=?", (key,)).fetchone()
            entries = json.loads(blob)
            if not isinstance(entries, list):
                raise ValueError
            for i, entry in enumerate(entries):
                if not isinstance(entry, dict) or not isinstance(entry.get("content"), str):
                    raise ValueError
                if not scope.allows(entry.get("path")):
                    counts["instruction_location"] += 1
                elif reason := hold(entry, scope, allowed):
                    counts[reason] += 1
                else:
                    yield Event(sid, "core/instructions", i, "instruction", -1, entry, position)
        except (ValueError, TypeError, AttributeError, RecursionError):
            counts["unresolved_instruction"] += 1


def inbox(db, sid, scope, allowed, counts):
    """A queued shell notification is not evidence of message delivery."""
    columns = {row[1] for row in db.execute("PRAGMA table_info(session_inbox)")}
    if not {"id", "session_id", "type", "payload", "delivery", "wake_on_restart",
            "enqueued_seq", "time_created"} <= columns:
        counts["unsupported_session_inbox"] += 1
        return
    for row in db.execute("""
        SELECT id,type,payload,delivery,wake_on_restart,enqueued_seq,time_created
        FROM session_inbox WHERE session_id=? ORDER BY enqueued_seq,id
    """, (sid,)):
        item = dict(row)
        try:
            payload = item["payload"] = json.loads(item["payload"])
            if (item["type"] != "synthetic" or not isinstance(payload, dict)
                    or payload.keys() - {"text", "description", "metadata"}
                    or not isinstance(payload.get("text"), str)
                    or payload["metadata"]["source"] != "shell"
                    or not isinstance(item["id"], str) or not isinstance(item["enqueued_seq"], int)):
                raise ValueError
            if reason := hold(item, scope, allowed):
                counts[reason] += 1
                continue
        except (ValueError, TypeError, KeyError, RecursionError):
            counts["unsupported_session_inbox"] += 1
            continue
        yield Event(sid, item["id"], -1, "queued", item["enqueued_seq"], item, "inbox")


def read(path, scope, counts, prior):
    # mode=ro rather than immutable: committed source rows can still be in the WAL.
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        db.execute("BEGIN")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        # Some migrated stores still contain earlier histories. A successful
        # V2 scan does not establish coverage of the legacy message tables.
        for table in ("message", "part"):
            if table in tables and db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone():
                counts["legacy_history"] += 1
                break
        versioned = r"(?:session|session_message|session_part|blob|blob_ref|instruction_state|instruction_blob)_v\d+"
        if any(re.fullmatch(versioned, name)
               for name in tables - V2.keys() - {"blob_v2", "blob_ref_v2"}):
            counts["unknown_opencode_layout"] += 1
        for table, required in V2.items():
            columns = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
            if table not in tables or not columns.issuperset(required.split()):
                counts["unsupported_opencode_schema"] += 1
                return
        allowed = locations(db, scope, counts, prior)
        projects = set()
        if "instruction_state" in tables and "instruction_blob" not in tables:
            counts["missing_instruction_table"] += 1
        if ("blob_ref" in tables and "blob" not in tables
                or "blob_ref_v2" in tables and "blob_v2" not in tables):
            counts["missing_blob_table"] += 1
        for sid, row in allowed.items():
            project = row["project_id"]
            if project not in projects and project != "global":
                projects.add(project)
                info = dict(db.execute("""
                    SELECT worktree, name, vcs, time_created FROM project WHERE id=?
                """, (project,)).fetchone())
                if reason := hold(info, scope, allowed):
                    counts[reason] += 1
                else:
                    yield Event("", project, -1, "project", -1, info)

            session = dict(db.execute("""
                SELECT project_id, directory, path, title, version, agent, model, time_created
                FROM session_v2 WHERE id=?
            """, (sid,)).fetchone())
            if "start" in row:
                session["current_directory"] = session["directory"]
                session["directory"] = row["start"]
                if not row["start"]:
                    counts["unknown_start"] += 1
            for field in ("parent_id", "fork_session_id"):
                if row[field] in allowed:
                    session[field] = row[field]
                elif row[field]:
                    counts["relay"] += 1
            reason = hold(session, scope, allowed, row["directory"])
            if scope.all_work and reason == "credential":  # Without its session row, a conversation isn't found again.
                session["title"] = mask_credentials(session["title"])
                session["credential_masked"] = True
                if not (reason := hold(session, scope, allowed, row["directory"])):
                    counts["masked_message"] += 1
            if reason:
                counts[reason] += 1
            else:
                yield Event(sid, "", -1, "session", -1, session)
            counts["sessions"] += 1
            yield from conversation(db, sid, scope, allowed, counts, path.parent, tables)
            orphaned, = db.execute("""
                SELECT count(*) FROM session_part p WHERE p.session_id=? AND NOT EXISTS (
                    SELECT 1 FROM session_message m WHERE m.id=p.message_id AND m.session_id=p.session_id
                )
            """, (sid,)).fetchone()
            if orphaned:
                counts["orphan_parts"] += orphaned

            if "instruction_entry" in tables:
                for entry in db.execute("""
                    SELECT key, value, removed, time_created FROM instruction_entry WHERE session_id=?
                """, (sid,)):
                    instruction = dict(entry)
                    if reason := hold(instruction, scope, allowed):
                        counts[reason] += 1
                    else:
                        yield Event(sid, entry["key"], -1, "instruction", -1, instruction, "instruction")
            if "instruction_state" in tables and "instruction_blob" in tables:
                yield from instructions(db, sid, scope, allowed, counts)
            if "blob_v2" in tables:
                linked = """AND NOT EXISTS (SELECT 1 FROM blob_ref_v2 r
                            WHERE r.blob_id=b.id AND r.session_id=b.session_id)""" if "blob_ref_v2" in tables else ""
                if db.execute(f"SELECT 1 FROM blob_v2 b WHERE session_id=? {linked} LIMIT 1", (sid,)).fetchone():
                    counts["unlinked_blob"] += 1
            if "session_inbox" in tables:
                yield from inbox(db, sid, scope, allowed, counts)
            if "artifact" in tables and db.execute(
                "SELECT 1 FROM artifact WHERE session_id=? LIMIT 1", (sid,)
            ).fetchone():
                counts["unsupported_artifact"] += 1
