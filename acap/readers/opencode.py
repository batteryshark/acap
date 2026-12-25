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
from ..scope import hold, mask_credentials, screened, unread, withhold
from . import opencode_events
from .streams import native_bytes


V2 = {
    "session_v2": "id directory path project_id workspace_id parent_id fork_session_id title version agent model time_created",
    "project": "id worktree name vcs time_created",
    "session_message": "session_id id seq type time_created data",
    "session_part": "session_id message_id ordinal type call_id time_created data",
}


# Command output that a record points to.
SHELL_FILE = re.compile(r"/shell/(\w+/sh_\w+\.out)")
# Tables with a session_id that the reader handles, or that only point to content kept elsewhere.
TABLES = {"session_message", "session_part", "session_inbox", "instruction_entry", "instruction_state",
          "artifact", "blob_ref", "blob_ref_v2", "blob_v2", "session_asset"}


def switched(data):
    """The directories a location-switched message moved to and from."""
    switch = json.loads(data)
    paths = [switch["location"]["directory"]]
    if "previous" in switch:  # Since 2.6 the old location is wrapped like the new one.
        previous = switch["previous"]
        paths.append(previous.get("location", previous)["directory"])
    return paths


def locations(db, scope, counts, prior):
    allowed = {}
    for row in db.execute("""
        SELECT s.id, s.directory, s.path, s.project_id, s.workspace_id,
               s.parent_id, s.fork_session_id, p.worktree
        FROM session_v2 s LEFT JOIN project p ON p.id=s.project_id
    """):
        sid = row["id"]
        if sid and scope.all_work:  # Where it ran is a detail here, not a condition.
            allowed[sid] = dict(row)
            continue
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
            paths = switched(row["data"])
            if all(scope.allows(p) for p in paths):
                allowed[sid].setdefault("start", paths[1] if len(paths) > 1 else None)
                continue
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            pass
        if scope.all_work:
            continue
        del allowed[sid]
        counts["unknown_location"] += 1

    # Forks can replay a prefix. Ordinary workers qualify independently.
    while missing := [s for s, row in allowed.items() if not scope.all_work
                      and row["fork_session_id"] and row["fork_session_id"] not in allowed]:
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
    if data is None:
        try:
            data = json.loads(row["data"])
        except (ValueError, TypeError, RecursionError):
            data = row["data"]
    if not isinstance(data, dict):
        data = {"data": data}
    if data.get("name") == "openchamber_secret":
        counts["credential"] += 1
        return
    metadata = data.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    if not scope.all_work and row["type"] == "synthetic" and metadata.get("source") in (
        "subagent", "openchamber-session", "openchamber-operator-child"
    ) and not any(metadata.get(k) in allowed for k in ("childID", "sessionID", "parentSessionID")):
        counts["relay"] += 1
        return

    state = data.get("state") if row["type"] == "tool" else None
    try:
        decoded, unknown = opencode_events.read(table, row["type"], data)
        metadata = state.get("metadata", {}) if state else {}
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        counts["unreadable"] += 1
        decoded, unknown, metadata = [("unknown", {"type": row["type"]})], data, {}
    else:
        if unknown:
            counts["unknown_field"] += 1
    if not scope.all_work and data.get("name") == "subagent":
        if isinstance(state, dict) and state.get("status") == "completed" and not metadata.get("sessionID"):
            counts["relay"] += 1
            return
    masked = False
    if unknown:
        # An unknown part can still show that the record belongs to other work.
        unknown, masked, reason = screened(withhold(unknown), scope, lambda v: hold(v, scope, allowed, directory))
        if reason in ("relay", "location"):
            counts[reason] += 1
            return
        unknown = {"withheld": reason} if scope.all_work and reason else unread(unknown, scope)
    for i, (kind, payload) in enumerate(decoded):
        policy = scope.tools if kind in ("tool_call", "tool_result") else scope
        payload, found, reason = screened(payload, scope, lambda v: hold(v, policy, allowed, directory))
        masked = masked or found
        if reason:
            counts[reason] += 1
            if not scope.all_work:
                return
            decoded, unknown, metadata = [("unknown", {"type": row["type"]})], {"withheld": reason}, {}
            break
        decoded[i] = kind, payload
    if metadata.get("outputPath"):
        try:
            output = tool_output(root, metadata["outputPath"])
        except (OSError, ValueError, TypeError, RuntimeError):
            counts["missing_output"] += 1
        else:
            output, found, reason = screened(output, scope, lambda v: hold(v, scope, allowed, directory))
            masked = masked or found
            if reason:
                counts[reason] += 1
                if not scope.all_work:
                    return
                output = "[withheld: a credential that can't be masked]"
            decoded[-1][1]["full_output"] = output
    elif metadata.get("truncated"):
        counts["truncated"] += 1
    if masked:
        counts["masked_tool" if row["type"] == "tool" else "masked_message"] += 1

    records = []
    for kind, payload in decoded:
        detail = {"type": row["type"], "created": row["time_created"], "payload": payload}
        if masked:
            detail["credential_masked"] = True
        if unknown:
            detail["not_understood"] = unknown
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
        part = part.copy() if isinstance(part, dict) else {"data": part}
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
            try:
                directory = switched(message["data"])[0]
            except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
                pass  # Checked in locations(), so only possible in all-work mode.
        data = None
        inline = []
        if message["type"] == "assistant":
            try:
                data = json.loads(message["data"])
            except (ValueError, TypeError, RecursionError):
                pass
            if isinstance(data, dict):
                data.pop("providerState", None)
                if isinstance(data.get("content"), list) and data["content"]:
                    inline = data["content"]
                    data["content"] = []
        # Parts inherit their message's provenance, including a denied relay.
        header = decode_row(message, scope, allowed, counts, root, directory, data=data) or []
        if not header and not scope.all_work:
            continue
        rows = db.execute("""
            SELECT 'session_part' AS origin, session_id, message_id AS id,
                   ? AS seq, ordinal, type, call_id, time_created, data
            FROM session_part WHERE session_id=? AND message_id=? ORDER BY ordinal
        """, (message["seq"], sid, message["id"])).fetchall()
        if inline and rows:
            counts["ambiguous_parts"] += 1
            if not scope.all_work:
                continue
            data = {"content": withhold(mask_credentials(inline))}
            yield Event(sid, message["id"], -1, "unknown", message["seq"],
                        {"type": "assistant", "not_understood": data}, "inline")
            inline = []
        yield from header
        mixed = False
        parts = inline_parts(message, inline) if inline else ((row, None) for row in rows)
        for part, content in parts:
            records = decode_row(part, scope, allowed, counts, root, directory, data=content)
            if records:
                yield from records
            else:
                mixed = True

        files = header[0].data["payload"].get("files", []) if header else []
        expected = {file["uri"] for file in files if "uri" in file}
        for digest, mime, body in attachments(db, root, message, tables, mixed and not scope.all_work, counts):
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
            if scope.all_work and not isinstance(entries, list):
                entries = [entries]
            if not isinstance(entries, list):
                raise ValueError
            for i, entry in enumerate(entries):
                if not isinstance(entry, dict) or not isinstance(entry.get("content"), str):
                    if not scope.all_work:
                        raise ValueError
                    entry = {"not_understood": withhold(entry if isinstance(entry, dict) else {"entry": entry})}
                elif not scope.all_work and not scope.allows(entry.get("path")):
                    counts["instruction_location"] += 1
                    continue
                entry, _, reason = screened(entry, scope, lambda v: hold(v, scope, allowed))
                if reason:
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
            if scope.all_work:
                pass
            elif (item["type"] != "synthetic" or not isinstance(payload, dict)
                    or payload.keys() - {"text", "description", "metadata"}
                    or not isinstance(payload.get("text"), str)
                    or payload["metadata"]["source"] != "shell"
                    or not isinstance(item["id"], str) or not isinstance(item["enqueued_seq"], int)):
                raise ValueError
            item, _, reason = screened(item, scope, lambda v: hold(v, scope, allowed))
            if reason:
                counts[reason] += 1
                continue
        except (ValueError, TypeError, KeyError, RecursionError):
            counts["unsupported_session_inbox"] += 1
            continue
        yield Event(sid, item["id"], -1, "queued", item["enqueued_seq"], item, "inbox")


def shell_output(db, root, scope, allowed, counts):
    """Full command output. A tool result holds a cut-off copy, and OpenCode deletes these files after a week."""
    seen = set()
    for sid, part in db.execute("""
        SELECT session_id, data FROM session_part WHERE type='tool' AND instr(data, '/shell/') > 0 ORDER BY rowid
    """):
        for name in SHELL_FILE.findall(part):
            path = root / "shell" / name
            if name in seen or not path.is_file():
                continue
            seen.add(name)
            try:
                data = {"name": path.name, "text": native_bytes(path).decode(errors="replace")}
            except (OSError, ValueError, RuntimeError):
                counts["missing_output"] += 1
                continue
            data, _, reason = screened(data, scope, lambda v: hold(v, scope, allowed))
            if reason:
                counts[reason] += 1
                continue
            yield Event(sid, path.name, -1, "artifact", -1, data, "shell")


def other_tables(db, tables, allowed, scope, counts):
    """A table of session records this version has never seen. Save its rows as they are."""
    for table in sorted(tables - TABLES - V2.keys()):
        columns = db.execute(f'PRAGMA table_info("{table}")').fetchall()
        if "session_id" not in {c["name"] for c in columns}:
            continue
        keys = [c["name"] for c in columns if c["pk"]]
        for number, row in enumerate(db.execute(f'SELECT * FROM "{table}"')):
            row = dict(row)
            # A job is background work that a session started. We know that one.
            kind, field = ("metadata", "payload") if table == "job" else ("unknown", "not_understood")
            data = {"type": table, field: withhold(row)}
            data, _, reason = screened(data, scope, lambda v: hold(v, scope, allowed))
            if reason:
                counts[reason] += 1
                data = {"type": table, "not_understood": {"withheld": reason}}
            item = ":".join(str(row[k]) for k in keys) if keys else str(number)
            yield Event(str(row["session_id"] or ""), f"{table}:{item}", -1, kind, -1, data)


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
                """, (project,)).fetchone() or {"worktree": row["directory"]})
                info, _, reason = screened(info, scope, lambda v: hold(v, scope, allowed))
                if reason:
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
            session, masked, reason = screened(session, scope, lambda v: hold(v, scope, allowed, row["directory"]))
            if masked:
                session["credential_masked"] = True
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
                    instruction, _, reason = screened(dict(entry), scope, lambda v: hold(v, scope, allowed))
                    if reason:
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
        if scope.all_work:
            yield from other_tables(db, tables, allowed, scope, counts)
            yield from shell_output(db, path.parent, scope, allowed, counts)
