"""Compare the archive with what each source holds.

A reader can't report what it fails to notice. So this counts the native
records with its own few lines per source, and looks for each one in the
archive. It names kinds and fields, never content.
"""
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone
import json
import re
import sqlite3
import time

from . import archive, private
from .readers import antigravity, claude, codex, opencode, streams

STALE = 2 * 86400
LATE = 3600  # A record can reach the disk some time after the time it carries.


def seconds(value):
    """An epoch in s or ms, or an ISO time, as seconds. None if there is none."""
    if type(value) in (int, float):
        return value / 1000 if value > 1e11 else value
    try:
        found = datetime.fromisoformat(value)
        return (found if found.tzinfo else found.replace(tzinfo=timezone.utc)).timestamp()
    except (TypeError, ValueError):
        return None


def connect(path):
    return closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True))


def jsonl(path):
    """Rows with their time. A row without one happened no later than the next that has one."""
    rows = list(streams.json_rows(path, problems := Counter()))
    after = path.stat().st_mtime
    for number, row in reversed(rows):
        after = seconds(row.get("timestamp")) or after
        yield number, row, after
    for _ in range(problems["unreadable"]):
        yield None, None, after


# Each source yields (kind of record, its key in the archive, time, field names, reason to leave it out).
# A key is (conversation, item) or (conversation, item, ordinal, slot). None is a place ACap doesn't read.

OPENCODE_TABLES = set("""session_v2 session_message session_part instruction_state instruction_entry instruction_blob
    project session_inbox credential event_sequence kv space worktree migration sqlite_sequence sqlite_stat1
    sqlite_stat4""".split())  # Checked below, a queue whose rows become messages, or OpenCode's own state.


def opencode_records(path, saved):
    with connect(path) as db:
        tables = {t for t, in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        begun = dict(db.execute("SELECT id,time_created FROM session_v2"))
        named = set()
        for sid, created in begun.items():
            yield "conversation", (sid, ""), created, (), None
        for sid, mid, kind, created, data in db.execute(
                "SELECT session_id,id,type,time_created,data FROM session_message"):
            data = load(data)
            yield f"{kind} message", (sid, mid, -1, ""), created, data, None
            for n, part in enumerate(data["content"] if isinstance(data.get("content"), list) else ()):
                yield "message part", (sid, mid, n, ""), created, part if isinstance(part, dict) else (), None
        for sid, mid, n, kind, created, data in db.execute(
                "SELECT session_id,message_id,ordinal,type,time_created,data FROM session_part"):
            named.update(re.findall(r"sh_\w+\.out", data))
            data = load(data)
            why = "holds a secret the user typed in" if data.get("name") == "openchamber_secret" else None
            yield f"{kind} part", (sid, mid, n, ""), created, data, why
            state = data.get("state")
            if kind == "tool" and isinstance(state, dict) and state.get("status") in ("completed", "error"):
                # In a format ACap can't read yet, the call and its result are saved as one record.
                key = (sid, mid, n, "") if (sid, mid, n, "unknown") in saved else (sid, mid, n, "result")
                times = data["time"] if isinstance(data.get("time"), dict) else {}
                yield "tool result", key, times.get("completed", created), state, why
        for sid, values in db.execute("SELECT session_id,current_values FROM instruction_state"
                                      if "instruction_state" in tables else "SELECT 1,1 WHERE 0"):
            if load(values).get("core/instructions"):
                yield "project instructions", (sid, "core/instructions"), begun.get(sid), (), None
        for sid, key, created in db.execute("SELECT session_id,key,time_created FROM instruction_entry"
                                            if "instruction_entry" in tables else "SELECT 1,1,1 WHERE 0"):
            yield "instruction", (sid, key), created, (), None
        for table in sorted(tables - OPENCODE_TABLES):
            columns = {c[1] for c in db.execute(f'PRAGMA table_info("{table}")')}
            time = "time_created" if "time_created" in columns else "NULL"
            why = "an index of files in the project folder" if table == "session_asset" else None
            if "session_id" not in columns:
                for created, in db.execute(f'SELECT {time} FROM "{table}"'):
                    yield f"row in the {table} table", None, created, columns, why
                continue
            seen = Counter()
            for sid, created in db.execute(f'SELECT session_id,{time} FROM "{table}" ORDER BY 2'):
                seen[sid] += 1
                attached = table in ("blob_ref", "blob_ref_v2", "blob_v2")
                if seen[sid] > (saved["attachments", sid] if attached else saved["table", sid, table]):
                    yield f"row in the {table} table", None, created or begun.get(sid), columns, why


    for file in sorted((path.parent / "shell").glob("*/*")):
        why = None if file.name in named else "its tool result was not cut off"
        yield "file of command output", ("shell", file.name), file.stat().st_mtime, (), why


def load(data):
    try:
        data = json.loads(data)
    except (ValueError, TypeError, RecursionError):
        data = None
    return data if isinstance(data, dict) else {}


def claude_records(path, saved):
    for file in sorted(path.rglob("*")):
        if not file.is_file():
            continue
        changed = file.stat().st_mtime
        project, *middle = file.relative_to(path).parts[:-1] or ("",)
        if middle == ["memory"]:
            yield "memory file", ("memory", file.name), changed, (), None
            continue
        if middle[1:] == ["tool-results"]:
            if not saved["file", file.name]:
                yield "tool output file", (middle[0], file.name), changed, (), None
            continue
        if not file.name.endswith((".jsonl", ".jsonl.zst")):
            if not file.name.endswith(".meta.json") and file.name != "sessions-index.json" and middle[1:] != ["workflows"]:
                yield f"{file.suffix or 'other'} file in {middle[-1] if len(middle) > 1 else 'a project'}", None, changed, (), None
            continue
        agent = file.name.split(".")[0]
        agent = agent[6:] if agent.startswith("agent-") else ""
        run = middle[3] if middle[1:3] == ["subagents", "workflows"] and len(middle) == 4 else ""
        if file.name == "journal.jsonl" and run:
            for number, row, when in jsonl(file):
                yield "workflow record", (middle[0], f"workflow:{run}:{number}"), when, row or (), None
            continue
        owner = middle[0] if middle else file.name.split(".")[0]
        if agent and not middle:  # The old layout names its owner inside.
            owner = next((r["sessionId"] for _, r, _ in jsonl(file) if r and r.get("sessionId")), "")
        if middle and not (agent and (run or middle[1:] == ["subagents"])):
            yield f"transcript in {middle[-1] if len(middle) > 1 else 'a session folder'}", None, changed, (), None
            continue
        sid = claude.Log(file, path / project, owner, agent, run).sid
        rows = sorted(jsonl(file), key=lambda r: r[0] or 0)
        if rows:
            yield "conversation", (sid, ""), rows[0][2], (), None
        seen = Counter()
        for number, row, when in rows:
            if row is None:
                yield "line that isn't JSON", None, when, (), None
                continue
            kind, item, slot = row.get("type"), f"line:{number}", ""
            if claude.identifier(row.get("uuid")):
                item = row["uuid"]
                seen[item] += 1
                slot = str(seen[item]) if seen[item] > 1 else ""
            message = row.get("message")
            blocks = message.get("content") if isinstance(message, dict) else None
            if kind in ("user", "assistant") and isinstance(blocks, list) and blocks:
                for n, block in enumerate(blocks):
                    block = block if isinstance(block, dict) else {"type": "text"}
                    why = None
                    if str(block.get("type")).endswith(("thinking", "thinking_summary")):
                        if not any(block.get(k) for k in ("thinking", "text", "summary")):
                            why = "encrypted reasoning without visible text"
                    yield f"{block.get('type')} block", (sid, item, n, slot), when, block, why
                continue
            why = claude.NOT_SAVED.get(kind)
            label, fields = f"{kind} row", row
            if kind == "attachment" and isinstance(row.get("attachment"), dict):
                fields = row["attachment"]
                label = f"{fields.get('type')} attachment"
                why = claude.NOT_SAVED_ATTACHMENTS.get(fields.get("type"))
                if fields.get("type") == "session_context" and "gitStatus" not in (fields.get("context") or {}):
                    why = "names the account"
            yield label, (sid, item, 0, slot), when, fields, why


def codex_records(path, saved):
    for folder in ("sessions", "archived_sessions"):
        for file in sorted((path / folder).rglob("*")):
            if not file.is_file() or not file.stat().st_size:
                continue
            if file.suffix == ".zst" and file.with_suffix("").is_file():
                continue
            if ".jsonl" not in file.name:
                yield f"{file.suffix or 'other'} file in {folder}", None, file.stat().st_mtime, (), None
                continue
            rows = sorted(jsonl(file), key=lambda r: r[0] or 0)
            name = codex.FILENAME.search(file.name)
            head = rows[0][1] if rows else None
            head = (head.get("payload") if isinstance(head.get("payload"), dict) else head) if head else {}
            sid = head.get("id") or (name[1] if name else file.name)
            page = name[2] if name and name[2] else "rollout"
            yield "conversation", (sid, ""), rows[0][2] if rows else None, (), None
            for number, row, when in rows:
                if row is None:
                    yield "line that isn't JSON", None, when, (), None
                    continue
                body = row.get("payload") if isinstance(row.get("payload"), dict) else row
                origin, kind = row.get("type"), body.get("type")
                if number == 1 and (origin == "session_meta" or "type" not in row):
                    continue  # Saved as the conversation.
                item = body.get("item") if isinstance(body.get("item"), dict) else {}
                kind = item.get("type") or kind or origin
                why = codex.NOT_SAVED.get(kind)
                if kind in ("reasoning", "Reasoning") and (body.get("summary") or item.get("summary_text")):
                    why = None
                yield f"{kind} record", (sid, page, number - 1), when, item or body, why
    known = set("""threads thread_spawn_edges stage1_outputs thread_goals _sqlx_migrations sqlite_sequence
        backfill_state remote_control_enrollments thread_sections consolidation_progress projects project_roots""".split())
    why = {**dict.fromkeys(("thread_turns", "thread_items", "thread_history_projection_state", "thread_read_receipts",
                            "turns", "facts", "session_model_ids"), "an index Codex builds from the saved records"),
           "logs": "Codex's own diagnostics", "queued_items": "a queue; its rows become messages"}
    for file in sorted([*path.glob("*.sqlite"), *path.glob("sqlite/*.sqlite")]):
        with connect(file) as db:
            for table, in db.execute("SELECT name FROM sqlite_schema WHERE type='table'").fetchall():
                if table not in known:
                    for _ in range(db.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0]):
                        yield f"row in the {table} table", None, None, (), why.get(table)


def antigravity_records(path, saved):
    summaries = path / "conversation_summaries.db"
    if summaries.is_file():
        with connect(summaries) as db:
            changed = max(f.stat().st_mtime for f in path.glob("conversation_summaries.db*"))
            for sid, in db.execute("SELECT conversation_id FROM conversation_summaries"):
                yield "conversation", (sid, ""), changed, (), None
    for file in sorted((path / "conversations").glob("*")):
        if file.name.endswith(("-wal", "-shm", "-journal")):
            continue
        changed = max(f.stat().st_mtime for f in file.parent.glob(file.name + "*"))
        sid = file.stem
        yield "conversation", (sid, ""), changed, (), None
        if file.suffix != ".db":
            yield f"conversation in a {file.suffix or 'nameless'} file", None, changed, (), None
            continue
        with connect(file) as db:
            for idx, kind in db.execute("SELECT idx,step_type FROM steps"):
                # Steps are only added. One before a saved step was there at the time.
                when = 0 if idx < saved["last", sid] else changed
                yield f"type {kind} step", (sid, str(idx)), when, (), None
            for table, in db.execute("SELECT name FROM sqlite_schema WHERE type='table'").fetchall():
                if table not in ("steps", "trajectory_metadata_blob", "trajectory_meta", "gen_metadata",
                                 "executor_metadata", "parent_references", "battle_mode_infos"):
                    for _ in range(db.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0]):
                        yield f"row in the {table} table", None, changed, (), None
    for file in sorted((path / "brain").rglob("*")):
        if not file.is_file():
            continue
        sid, *middle = file.relative_to(path / "brain").parts[:-1] or ("",)
        name, changed = file.relative_to(path / "brain" / sid).as_posix(), file.stat().st_mtime
        area = middle[1] if middle[:1] == [".system_generated"] and len(middle) > 1 else middle[0] if middle else ""
        if area == "logs":
            continue  # A second copy of the steps.
        why = {"scratch": "the agent's working folder, not its history",
               ".tempmediaStorage": "copies of media in the steps", ".user_uploaded": "saved with the message"}.get(area)
        if file.suffix.lower() in antigravity.MEDIA:
            why = why or "saved with the step that shows it"
        yield f"file in {area or 'the conversation folder'}", (sid, name), changed, (), why


RECORDS = {"opencode": opencode_records, "claude": claude_records, "codex": codex_records,
           "antigravity": antigravity_records}


def archived(db, source):
    """Every saved key, plus the few counts the sources above ask for."""
    saved = Counter()
    for sid, item, ordinal, slot, kind in db.execute(
            "SELECT session_id,item_id,ordinal,slot,kind FROM revisions WHERE source=?", (source,)):
        saved[sid, item, ordinal, slot] = saved[sid, item, ordinal] = saved[sid, item] = 1
        if kind == "unknown":
            saved[sid, item, ordinal, "unknown"] = 1
        if kind == "memory":
            saved["memory", slot.removeprefix("memory:")] = 1
        if slot == "shell":
            saved["shell", item] = 1
        if slot.startswith("attachment:"):
            saved["attachments", sid] += 1
        if source == "opencode" and ":" in item:
            saved["table", sid, item.partition(":")[0]] += 1
        if source.startswith("antigravity") and item.isdecimal():
            saved["last", sid] = max(saved["last", sid], int(item))
    if source.startswith("claude"):
        # An output file is in the result that points to it, or has a record of its own.
        for data, in db.execute("""SELECT data FROM revisions WHERE source=? AND kind='tool_result'
                                   AND data LIKE '%tool-results%'""", (source,)):
            payload = json.loads(data).get("payload", {})
            images = isinstance(payload.get("content"), list) and any(
                isinstance(b, dict) and b.get("type") == "image" for b in payload["content"])
            if images or "full_output" in payload:
                for name in re.findall(r"tool-results/([\w.-]+)", data):
                    saved["file", name] = 1
    return saved


def plain(names):
    """Field names are format, but a dictionary's keys can be content."""
    return ", ".join(sorted({n if re.fullmatch(r"[\w.#-]{1,40}", str(n)) else "?" for n in map(str, names)})[:5])


def source_problems(db, source, path, known):
    scan = db.execute("""SELECT started,finished,id=(SELECT max(id) FROM scans WHERE source=?1) FROM scans
                         WHERE source=?1 AND finished IS NOT NULL ORDER BY id DESC LIMIT 1""", (source,)).fetchone()
    if not scan:
        yield "no capture has ever finished"
        return
    if not scan[2]:
        yield f"the last capture stopped early; the one before finished at {scan[1]} UTC"
    start = seconds(scan[0])
    if time.time() - start > STALE:
        yield f"the last finished capture is from {scan[1]} UTC"
    missing, where, fields, present, left_out = Counter(), defaultdict(set), defaultdict(Counter), defaultdict(set), Counter()
    saved = archived(db, source)
    for kind, key, when, names, why in RECORDS[source.partition("-")[0]](path, saved):
        if key and saved[key]:
            present[kind].update(names)
        elif why:
            left_out[kind, why] += 1
        elif (seconds(when) or 0) < start - LATE:  # What came later is for the next capture.
            missing[kind] += 1
            fields[kind].update(list(names))
            if key and key[0] not in ("shell", "memory"):
                where[kind].add(key[0])
    for kind, n in missing.most_common():
        line = f"{n} not saved: {plain([kind]) if re.fullmatch(r'[\w.-]+', kind) else kind}"
        if where[kind]:
            line += f", in {len(where[kind])} conversation{'s' * (len(where[kind]) > 1)}"
        new = Counter({f: count for f, count in fields[kind].items() if f not in present[kind]})
        if new and present[kind]:
            line += f"; {max(new.values())} have a field no saved one has: {plain([f for f, _ in new.most_common(5)])}"
        yield line
    if known:
        for (kind, why), n in sorted(left_out.items(), key=str):
            print(f"left out: {source}: {n} {kind}: {why}")


def not_understood(db):
    """Saved, but in a format the reader didn't know at the time."""
    found = Counter()
    for source, kind, data in db.execute("""SELECT source,kind,data FROM latest
            WHERE data LIKE '%"not_understood":%' AND json_type(data,'$.not_understood') IS NOT NULL"""):
        data = json.loads(data)
        names = data["not_understood"]
        payload = data.get("payload")
        native = payload.get("type") if isinstance(payload, dict) else None
        what = native or data.get("type") or data.get("step_type") or kind
        held = isinstance(names, dict) and names.keys() == {"withheld"}
        found[source, kind == "unknown", held, plain([what]), plain(names)] += 1
    return found


def run(directory, paths, known=False):
    problems = 0
    file = private.database(directory, create=False)
    with connect(file) as db:
        archive.check_format(db)
        for source, path in paths.items():
            try:
                if source.startswith("claude") and claude.projects_root(path) != path:
                    raise ValueError
                for line in source_problems(db, source, path, known):
                    problems += 1
                    print(f"{source}: {line}")
            except (OSError, ValueError, TypeError, KeyError, AttributeError, sqlite3.Error) as exc:
                problems += 1
                print(f"{source}: can't be compared ({type(exc).__name__}); its layout may have changed")
        for (source, whole, held, what, names), n in not_understood(db).most_common():
            if held:
                problems += 1
                print(f"{source}: {n} {what} saved without content; it holds a secret that can't be masked")
            else:
                print(f"note: {source}: {n} {what} saved " + (
                    "as found; this version can't read them yet" if whole else f"with the new field {names}"))
    return 3 if problems else 0
