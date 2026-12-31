"""Antigravity trajectories. Checked 2026-12-18: Windows Desktop sample and Mac CLI inventory.

Select by steps columns and each row's step_format, not the installed app.
Only format 0 (including the older implicit 0) has a verified decoder.
"""
from collections import Counter
from contextlib import closing, contextmanager
from dataclasses import replace
import base64
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3

from ..archive import Event
from ..private import single_file
from ..scope import Scope, hold, local_path, screened, unread, withhold
from . import antigravity_trajectory
from .streams import json_rows, native_bytes


ID = re.compile(r"[A-Za-z0-9_-]+")
UUID = re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", re.I)
TYPES = {"USER_INPUT": 14, "PLANNER_RESPONSE": 15, "ERROR_MESSAGE": 17,
         "CHECKPOINT": 23, "SYSTEM_MESSAGE": 101, "GENERIC": 132}
EVENTS = {14: "message", 15: "message", 17: "error", 23: "compaction", 101: "instruction",
          132: "tool_result"}
MEDIA = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".wav", ".mp3",
         ".ogg", ".m4a", ".flac", ".mp4", ".webm", ".mov"}
BAD_DATA = (ValueError, TypeError, AttributeError, KeyError, RecursionError)
LOG_FIELDS = set("""step_index type source status created_at content error error_code exit_code thinking thinking_summary
    tool_calls media model input_tokens output_tokens cache_read_tokens response_id truncated_fields call_id
    conversation_id sender recipient source_session_id source_conversation_id agent_id
    hideFromUser hide_from_user hidden""".split())
SUMMARY = ("conversation_id", "workspace_uris", "project_id", "parent_conversation_id",
           "agent_name", "title", "created_time", "nesting_depth", "step_count")


class Unsupported(ValueError):
    """A step we can't decode. Holds the name of its count."""


def safe(path):
    # The configured app directory is canonical. Reject links even between
    # conversations under it: the other conversation can be out of scope.
    if path.resolve() != path or (path.is_file() and not single_file(path)):
        raise ValueError
    return path


@contextmanager
def database(path):
    for suffix in ("", "-wal", "-shm", "-journal"):
        file = safe(path.with_name(path.name + suffix))
        if file.exists() and not file.is_file():
            raise ValueError
    if not path.exists():
        yield None
        return
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        db.execute("BEGIN")
        yield db


def summaries(path, counts):
    rows = {}
    with database(path / "conversation_summaries.db") as db:
        if db is None:
            return rows
        names = {r[1] for r in db.execute("PRAGMA table_info(conversation_summaries)")}
        if "conversation_id" not in names:
            raise ValueError
        columns = ", ".join(k for k in SUMMARY if k in names)
        for row in db.execute(f"SELECT {columns} FROM conversation_summaries"):
            sid = row["conversation_id"]
            if isinstance(sid, str) and ID.fullmatch(sid):
                rows[sid] = dict(row)
            else:
                counts["invalid_id"] += 1
    return rows


def roots(db, sid, summary, counts=None):
    raw = summary.get("workspace_uris") or "[]"
    uris = [raw] if raw.startswith("file:") or Path(raw).is_absolute() else json.loads(raw)
    if isinstance(uris, str):
        uris = [uris]
    if not isinstance(uris, list):
        raise ValueError
    if db is not None:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        known = {"steps", "trajectory_metadata_blob", "trajectory_meta", "gen_metadata",
                 "executor_metadata", "parent_references", "battle_mode_infos"}
        if counts is not None and any(not t.startswith("sqlite_") for t in tables - known):
            counts["unsupported_table"] += 1
        if "trajectory_meta" in tables:
            for cascade, in db.execute("SELECT cascade_id FROM trajectory_meta"):
                if cascade and cascade != sid:
                    raise ValueError
        if "trajectory_metadata_blob" in tables:
            for data, in db.execute("SELECT data FROM trajectory_metadata_blob WHERE id='main'"):
                uris.extend(antigravity_trajectory.workspaces(data))
    paths = list(dict.fromkeys(str(local_path(uri)) for uri in uris))
    if not paths or not all(Path(p).is_absolute() for p in paths):
        raise ValueError
    return paths


def locations(path, scope, counts):
    rows = summaries(path, counts)
    if not any((path / name).exists() for name in ("conversation_summaries.db", "conversations", "brain")):
        raise ValueError("Antigravity store not found")
    for name in ("knowledge", "projects"):
        folder = path / name
        if folder.is_symlink() or (folder.is_dir() and any(folder.iterdir())):
            counts["unsupported_" + name] += 1
    for folder in ("conversations", "brain"):
        base = safe(path / folder)
        if not base.is_dir():
            continue
        for entry in base.iterdir():
            if folder == "conversations" and entry.suffix not in (".db", ".pb"):
                if not entry.name.endswith((".db-wal", ".db-shm", ".db-journal")):
                    counts["unsupported_trajectory"] += 1
                continue
            sid = entry.stem if folder == "conversations" else entry.name
            if not ID.fullmatch(sid):
                counts["invalid_id"] += 1
                continue
            rows.setdefault(sid, {})
            if folder == "conversations" and entry.suffix == ".pb":
                counts["unsupported_legacy"] += 1
    allowed = {}
    for sid in sorted(rows):
        try:
            with database(path / "conversations" / f"{sid}.db") as db:
                paths = roots(db, sid, rows[sid])
            if not all(scope.allows(p) for p in paths):
                counts["excluded_sessions"] += 1
            elif reason := hold([sid, paths], scope, rows):
                counts[reason] += 1
            else:
                allowed[sid] = paths
        except (*BAD_DATA, RuntimeError, OSError, sqlite3.Error):
            if scope.all_work:
                allowed[sid] = []
            else:
                counts["unknown_location"] += 1
    return rows, allowed


def chunk_rows(files, counts):
    # Chunks are byte ranges, not necessarily complete JSON lines or UTF-8.
    tail = b""
    previous = None
    for path in sorted(files, key=lambda f: int(f.stem)):
        if previous is not None and int(path.stem) != previous + 1:
            counts["missing_chunk"] += 1
            return
        previous = int(path.stem)
        with safe(path).open("rb") as stream:
            for piece in stream:
                tail += piece
                if tail.endswith(b"\n"):
                    try:
                        obj = json.loads(tail)
                        if not isinstance(obj, dict):
                            raise ValueError
                        yield obj
                    except BAD_DATA:
                        counts["unreadable"] += 1
                    tail = b""
    if tail:
        counts["partial_tail"] += 1


def logs(brain, counts):
    folder = brain / ".system_generated/logs"
    for name in ("transcript_full", "transcript"):
        path = safe(folder / (name + ".jsonl"))
        if path.is_file():
            yield from (obj for _, obj in json_rows(path, counts))
            return
        chunks = safe(folder / "chunks" / name)
        if chunks.is_dir():
            files = [f for f in chunks.iterdir() if f.stem.isdecimal() and f.is_file()]
            if files:
                yield from chunk_rows(files, counts)
                return


def ordered_logs(brain, counts, stray):
    # Parallel tools in Desktop sometimes finish in the opposite order.
    # One record of lookahead repairs adjacent swaps without buffering a lead.
    pending = None
    for obj in logs(brain, counts):
        idx = obj.get("step_index")
        if type(idx) is not int or not 0 <= idx < 2**63:
            counts["invalid_log_index"] += 1
            stray.append(obj)
            continue
        if pending is None:
            pending = obj
        elif idx < pending["step_index"]:
            yield obj
        else:
            yield pending
            pending = obj
    if pending is not None:
        yield pending


def pairs(db, brain, counts, stray):
    """Streaming outer join. A DB-only row (notably error 17) is normal.

    Log rows without a position of their own go to stray.
    """
    rows = iter(())
    if db is not None:
        columns = {r[1] for r in db.execute("PRAGMA table_info(steps)")}
        names = ("idx", "step_type", "step_payload", "step_format", "has_subtrajectory",
                 "status", "metadata", "error_details")
        if not columns.issuperset(names[:3]):
            counts["unsupported_database"] += 1
            return
        projection = ", ".join(k for k in names if k in columns)
        rows = iter(db.execute(f"SELECT {projection} FROM steps ORDER BY idx"))
    row = next(rows, None)
    last = -1
    try:
        for obj in ordered_logs(brain, counts, stray):
            idx = obj["step_index"]
            if idx <= last:
                counts["invalid_log_index"] += 1
                stray.append(obj)
                continue
            last = idx
            while row and row["idx"] < idx:
                yield row["idx"], dict(row), None
                row = next(rows, None)
            if row and row["idx"] == idx:
                yield idx, dict(row), obj
                row = next(rows, None)
            else:
                counts["log_only"] += 1
                yield idx, None, obj
    except (OSError, ValueError, RuntimeError):
        counts["unreadable_stream"] += 1
    while row:
        yield row["idx"], dict(row), None
        row = next(rows, None)


def decode(row, log, counts, scope):
    """Return (data, step), None for a hidden step, or raise Unsupported."""
    kind = row["step_type"] if row else TYPES.get(log.get("type"))
    if row and row.get("step_format", 0) != 0:
        raise Unsupported("unsupported_step_format")
    if kind not in EVENTS:
        raise Unsupported("unsupported_step")
    if row and row.get("has_subtrajectory"):
        raise Unsupported("unsupported_subtrajectory")
    if not scope.all_work and log and any(log.get(k) for k in ("hideFromUser", "hide_from_user", "hidden")):
        counts["hidden"] += 1
        return
    if log and TYPES.get(log.get("type")) != kind:
        counts["log_mismatch"] += 1
        log = None
    data = {"step_type": kind, "origin": "database" if row else "log"}
    step = antigravity_trajectory.decode(row) if row else {}
    if step.pop("unfinished", False) and not scope.all_work:
        raise ValueError
    for key in ("created_ns", "completed_ns"):
        if key in step:
            data[key] = step.pop(key)
    if row and isinstance(row.get("status"), int):
        data["status"] = row["status"]
    if log:
        data["origin"] = "database+log" if row else "log"
        for key in ("created_at", "source", "status"):
            if isinstance(log.get(key), str):
                data["log_" + key] = log[key]
        content = log.get("content") or ""
        if not isinstance(content, str) or not isinstance(log.get("error") or "", str):
            counts["unreadable_log"] += 1
            return (data, step) if row else None
        if kind == 14:
            request = re.search(r"<USER_REQUEST>\n?(.*?)\n?</USER_REQUEST>", content, re.S)
            if request:
                content = request[1]
        elif kind == 132:
            content = re.sub(r"^(?:Created At: [^\n]*\n)?(?:Completed At: [^\n]*\n)?", "", content)
        field = {17: "error", 132: "output"}.get(kind, "text")
        if kind == 17:
            content = log.get("error") or content
        if not row:
            step[field] = content
            if kind == 132:
                step.update(error=log.get("error", ""), call_id=log.get("call_id", ""))
            if kind == 15:
                step["calls"] = [{"name": c["name"], "call_id": c.get("id", ""),
                                  "input": c.get("args", {})} for c in log.get("tool_calls", [])]
            if log.get("truncated_fields") or re.search(r"<truncated \d+ bytes>", content):
                counts["truncated"] += 1
        elif content and not step[field]:
            step[field] = content
        elif (content and step[field].replace("\r\n", "\n") not in content.replace("\r\n", "\n")
              and not log.get("truncated_fields") and not re.search(r"<truncated \d+ bytes>", content)):
            counts["log_mismatch"] += 1
        if kind == 132 and not step.get("error") and log.get("error"):
            step["error"] = log["error"]
        if row and kind == 15 and log.get("tool_calls"):
            if not step["calls"]:
                # Compacted DB planner steps retain only response_id; backfill calls from transcript.
                step["calls"] = [{"name": c["name"], "call_id": c.get("id", ""),
                                  "input": c.get("args", {})} for c in log["tool_calls"]]
                step["_calls_from_log"] = True
            else:
                rendered = [{"name": c["name"], "args": c["input"]} for c in step["calls"]]
                if rendered != log["tool_calls"]:
                    counts["log_mismatch"] += 1
        if kind == 15 and isinstance(log.get("thinking_summary"), str):
            step["thinking_summary"] = log["thinking_summary"]
        if kind == 15 and isinstance(log.get("thinking"), str) and log["thinking"] and not step.get("thinking"):
            step["thinking"] = log["thinking"]
        media = log.get("media") or []
        if not isinstance(media, list):
            counts["unavailable_media"] += 1
            return data, step
        for item in media:
            if not isinstance(item, dict) or not isinstance(item.get("uri"), str):
                counts["unavailable_media"] += 1
                continue
            step.setdefault("media", []).append({"uri": item["uri"], "mime_type": item.get("mime_type")})
    return data, step


def screen(value, scope, allowed, directory):
    """Antigravity additionally uses UUIDs and PascalCase tool parameters."""
    if reason := hold(value, scope, allowed, directory):
        return reason
    todo = [value]
    while todo:
        obj = todo.pop()
        if isinstance(obj, dict):
            for key, item in obj.items():
                name = key.lower().replace("_", "")
                if not scope.all_work:
                    if name.endswith(("conversationid", "agentid")) or name in ("sender", "recipient"):
                        if item not in allowed:
                            return "relay"
                    if name.endswith(("conversationids", "agentids")):
                        if not isinstance(item, list) or any(ref not in allowed for ref in item):
                            return "relay"
                if name not in ("callid", "projectid"):
                    todo.append(item)
        elif isinstance(obj, list):
            todo.extend(obj)
        elif isinstance(obj, str):
            if "<conversation_history>" in obj or "<tool_result " in obj:
                return "opaque"
            if not scope.all_work and any(sid not in allowed for sid in UUID.findall(obj)):
                return "relay"


def attachments(brain, idx, media, scope, allowed, counts):
    seen = set()
    for ref in media:
        try:
            path = brain / local_path(ref["uri"])
            relative = path.relative_to(brain)
            name = str(relative)
            if name in seen:
                continue
            seen.add(name)
            if ".." in relative.parts or not isinstance(ref["mime_type"] or "", str):
                raise ValueError
            if not scope.all_work and (
                    reason := screen([name, ref["mime_type"]], scope, allowed, allowed[brain.name][0])):
                counts[reason] += 1
                continue
            if path.suffix.lower() not in MEDIA or not safe(path).is_file():
                raise ValueError
            raw = native_bytes(path)
            if scope.stub_media:
                data = {"name": name, "mime": ref["mime_type"],
                        "sha256": sha256(raw).hexdigest(), "bytes": len(raw)}
            else:
                data = {"name": name, "mime": ref["mime_type"],
                        "base64": base64.b64encode(raw).decode("ascii")}
            yield Event(brain.name, str(idx), -1, "media", idx, data, "media:" + name)
        except (*BAD_DATA, RuntimeError, OSError):
            counts["unavailable_media"] += 1


def events(sid, idx, data, step, calls, summary, thinking, media):
    kind = data["step_type"]
    if thinking or summary:
        payload = {"text": thinking or summary}
        if thinking and summary and summary != thinking:
            payload["summary"] = summary
        yield Event(sid, str(idx), -2, "thinking", idx, {**data, "payload": payload})
    if kind != 15 or step.get("text") or not (calls or thinking or summary):
        if kind in (14, 15):
            step["role"] = "user" if kind == 14 else "assistant"
        yield Event(sid, str(idx), -1, EVENTS[kind], idx, {**data, "payload": step})
    for n, call in enumerate(calls):
        cid = call.pop("call_id") or f"step{idx}-{n}"
        if (not isinstance(cid, str) or not isinstance(call["name"], str) or not call["name"]
                or not isinstance(call["input"], dict)):
            raise ValueError
        json.dumps(call, allow_nan=False)
        yield Event(sid, str(idx), n, "tool_call", idx, {**data, "call_id": cid, "payload": call})


def raw_step(sid, idx, row, log, scope, allowed, directory, counts):
    """A step in a new format: its readable fields, marked as not understood."""
    kind = row["step_type"] if row else log.get("type")
    raw = {}
    if row:
        skip = antigravity_trajectory.SIGNATURE if kind == 15 else ()
        raw = {k: antigravity_trajectory.readable(v, skip if k == "step_payload" else ()) for k, v in row.items()
               if k not in ("idx", "step_type")}
    if log:
        raw["log"] = log
    raw, _, reason = screened(withhold(raw), scope, lambda v: screen(v, scope, allowed, directory))
    if reason and (scope.all_work or reason in ("relay", "location")):
        counts[reason] += 1
        if not scope.all_work:
            return
        raw = {"withheld": reason}
    yield Event(sid, str(idx), -1, "unknown", idx, {"step_type": kind, "not_understood": unread(raw, scope)})


def conversation(db, brain, scope, allowed, counts, untrusted_parent):
    sid = brain.name
    directory = allowed[sid][0] if allowed[sid] else None
    pending, pending_names, stray = {}, Counter(), []
    state = {"implicit": None}

    def one(idx, row, log, stray=False):
        if (row and row["step_type"] == 15) or (log and log.get("type") == "PLANNER_RESPONSE"):
            state["implicit"] = None
        if log:
            if log.get("conversation_id", sid) != sid and not scope.all_work:
                counts["conflicting_id"] += 1
                return
            refs = {k: log[k] for k in ("sender", "recipient", "source_session_id",
                                        "source_conversation_id", "agent_id") if k in log}
            if not scope.all_work and (reason := screen(refs, scope, allowed, directory)):
                counts[reason] += 1
                return
        decoded = decode(row, log, counts, scope)
        if not decoded:
            return
        data, step = decoded
        kind = data["step_type"]
        media = step.pop("media", [])
        calls = step.pop("calls", [])
        calls_from_log = step.pop("_calls_from_log", False)
        summary = step.pop("thinking_summary", "")
        thinking = step.pop("thinking", "")
        if "subagents" in step and not scope.all_work:  # One outside the scope mustn't hold the summary.
            step["subagents"] = [s for s in step["subagents"] if s["conversation_id"] in allowed]
        if not scope.all_work and untrusted_parent and kind in (14, 23, 101):
            counts["relay"] += 1
            return
        if kind == 132:
            cid = step.pop("call_id") or state["implicit"]
            name = step.get("name")
            if cid in pending and (not name or name == pending[cid]):
                step["name"] = pending.pop(cid)
            elif name and pending_names[name] > 0:
                pending_names[name] -= 1
                if not pending_names[name]:
                    del pending_names[name]
            else:
                counts["unverified_result"] += 1
                if not scope.all_work:
                    return
            if cid:
                data["call_id"] = cid
            if step["output"].lstrip().startswith(("{", "[")):
                try:
                    step["parsed"] = json.loads(step["output"])
                except ValueError:
                    pass
        if not scope.all_work and kind == 101 and (step.get("message_kind") == "agent_message" or "[Message]" in step["text"]):
            counts["relay"] += 1
            return
        if not scope.all_work and kind == 14 and log and log.get("source") not in (None, "USER_EXPLICIT"):
            counts["relay"] += 1
            return
        if not scope.all_work and not (step.get("text") or step.get("output") or step.get("error")
                                       or calls or media or summary or thinking):
            raise ValueError
        if scope.all_work:
            new = antigravity_trajectory.new_fields(row) if row else {}
            new.update({f"log.{k}": v for k, v in (log or {}).items() if k not in LOG_FIELDS})
            if new:
                counts["unknown_field"] += 1
                data["not_understood"] = withhold(new)

        def check(value):
            data, step, summary, thinking, calls = value
            return (screen([data, summary, thinking], scope, allowed, directory)
                    or screen(step, scope.tools if kind == 132 else scope, allowed, directory)
                    or screen(calls, scope.tools, allowed, directory))

        (data, step, summary, thinking, calls), masked, reason = screened(
            [data, step, summary, thinking, calls], scope, check)
        if reason:
            if scope.all_work:
                raise ValueError
            counts[reason] += 1
            return
        if masked:
            data["credential_masked"] = True
            counts["masked_tool" if (kind == 132 or calls) else "masked_message"] += 1
        step.pop("input", None)  # Repeated in result metadata; checked above.
        step.pop("parsed", None)
        # Validate the entire step before admitting any of its parts.
        for record in list(events(sid, idx, data, step, calls, summary, thinking, media)):
            if record.kind == "tool_call" and not stray:
                cid = record.data["call_id"]
                name = record.data["payload"]["name"]
                if calls_from_log and cid == f"step{idx}-{record.ordinal}":
                    pending_names[name] += 1
                else:
                    pending[cid] = name
                # Log renderings can omit IDs. Never guess between parallel calls.
                if len(calls) == 1 and len(pending) == 1 and not pending_names:
                    state["implicit"] = cid
            yield record
        yield from attachments(brain, idx, media, scope, allowed, counts)

    for idx, row, log in pairs(db, brain, counts, stray):
        try:
            if type(idx) is not int or idx < 0:
                raise ValueError
            yield from one(idx, row, log)
        except Unsupported as exc:
            counts[str(exc)] += 1
            yield from raw_step(sid, idx, row, log, scope, allowed, directory, counts)
        except BAD_DATA:
            counts["unreadable"] += 1
            yield from raw_step(sid, idx, row, log, scope, allowed, directory, counts)
    if scope.all_work:
        for n, log in enumerate(stray, 1):  # A log row that repeats another's position, or has none.
            idx = log.get("step_index")
            idx = idx if type(idx) is int and 0 <= idx < 2**63 else 0
            try:
                found = list(one(idx, None, log, stray=True))
            except BAD_DATA:
                found = list(raw_step(sid, idx, None, log, scope, allowed, directory, counts))
            yield from (replace(record, slot=f"log:{n}{record.slot}") for record in found)


def side_files(brain, area, scope, allowed, counts):
    """Full step output, background task logs and messages between agents. The steps can hold a cut-off copy."""
    for path in sorted(area.rglob("*")) if area.is_dir() else [area]:
        if path.is_dir() or path.suffix.lower() in MEDIA:
            continue
        name = path.relative_to(brain).as_posix()
        try:
            data = {"name": name, "text": native_bytes(path).decode(errors="replace")}
            data, _, reason = screened(data, scope, lambda v: screen(v, scope, allowed, None))
            if reason:
                raise ValueError
            yield Event(brain.name, name, -1, "artifact", -1, data)
        except (ValueError, OSError, RuntimeError):
            counts["unreadable_artifact"] += 1


def artifacts(brain, scope, allowed, counts):
    if not safe(brain).is_dir():
        return
    for path in sorted(brain.iterdir()):
        if path.name == ".system_generated" and safe(path).is_dir():
            for area in sorted(path.iterdir()):
                if area.name == "logs":
                    continue
                if scope.all_work:
                    yield from side_files(brain, area, scope, allowed, counts)
                elif area.name not in ("steps", "subagents", "messages", "tasks"):
                    counts["unsupported_sidecar"] += 1
            continue
        if not re.fullmatch(r"[^.].*\.md(?:\.resolved(?:\.\d+)?|\.metadata\.json)?", path.name):
            if scope.all_work and path.is_file():
                yield from side_files(brain, path, scope, allowed, counts)
            elif path.name not in (".user_uploaded", ".tempmediaStorage", "scratch") and path.suffix.lower() not in MEDIA:
                counts["unsupported_sidecar"] += 1
            continue
        try:
            if not safe(path).is_file():
                raise ValueError
            text = path.read_text(encoding="utf-8")
            if path.name.endswith(".metadata.json"):
                meta = json.loads(text)
                data = {"name": path.name, **{k: meta[k] for k in ("summary", "artifactType", "updatedAt")
                                             if isinstance(meta.get(k), str)}}
            else:
                data = {"name": path.name, "text": text}
            data, _, reason = screened(data, scope, lambda v: screen(
                v, scope, allowed, allowed[brain.name][0] if allowed[brain.name] else None))
            if reason:
                counts[reason] += 1
                continue
            yield Event(brain.name, path.name, -1, "artifact", -1, data)
        except (*BAD_DATA, OSError, RuntimeError):
            counts["unreadable_artifact"] += 1


def read(path: Path, scope: Scope, counts: Counter, prior: set[str]):
    path = path.resolve(strict=True)
    rows, allowed = locations(path, scope, counts)
    if missing := prior - allowed.keys():
        counts["previously_saved_now_unavailable"] += len(missing)
    projects = set()
    for sid, paths in allowed.items():
        summary = rows[sid]
        brain = path / "brain" / sid
        try:
            with database(path / "conversations" / f"{sid}.db") as db:
                # Recheck on the same snapshot as the steps, without pinning
                # every conversation's WAL during the discovery pass.
                if not scope.all_work and (
                        roots(db, sid, summary, counts) != paths or not all(scope.allows(p) for p in paths)):
                    counts["changed_during_scan"] += 1
                    continue
                session = {"directory": paths[0] if paths else "", "workspaces": paths}
                parent = summary.get("parent_conversation_id")
                untrusted_parent = bool(parent or summary.get("nesting_depth")) and parent not in allowed
                if parent in allowed:
                    session["parent_id"] = parent
                elif untrusted_parent:
                    counts["relay"] += 1
                for key in ("title", "agent_name", "project_id", "created_time", "nesting_depth"):
                    if key == "title" and untrusted_parent:
                        continue
                    if isinstance(summary.get(key), (str, int)):
                        value, _, reason = screened({key: summary[key]}, scope, lambda v: screen(
                            v, scope, allowed, paths[0] if paths else None))
                        if reason:
                            counts[reason] += 1
                        else:
                            session.update(value)
                project = session.get("project_id") or ""
                for worktree in paths:
                    if (project, worktree) not in projects:
                        projects.add((project, worktree))
                        yield Event("", project or worktree, -1, "project", -1,
                                    {"worktree": worktree, "project_id": project}, worktree)
                yield Event(sid, "", -1, "session", -1, session)
                counts["sessions"] += 1
                if db is None:
                    counts["missing_database"] += 1
                elif summary.get("step_count") is not None:
                    if db.execute("SELECT count(*) FROM steps").fetchone()[0] != summary["step_count"]:
                        counts["step_count_mismatch"] += 1
                yield from conversation(db, brain, scope, allowed, counts, untrusted_parent)
            yield from artifacts(brain, scope, allowed, counts)
        except (*BAD_DATA, RuntimeError, OSError, sqlite3.Error):
            counts["unreadable_conversation"] += 1
