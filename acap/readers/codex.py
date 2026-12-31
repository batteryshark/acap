"""Codex rollouts. Checked 2026-12-18: CLI 0.178.0 and archived Windows Desktop.

Recognize legacy and enveloped rows within each rollout. Optional stores
can change independently of the rollout format and of one another.
"""
from collections import Counter, defaultdict
from contextlib import ExitStack, closing
from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
import sqlite3

from ..archive import Event
from ..private import single_file
from ..scope import Scope, damaged, hold, screened, unread, withhold
from .streams import BROKEN, json_rows, linked, store_files


BAD_DATA = (ValueError, TypeError, KeyError, AttributeError, RecursionError)
# Rows that are left out on purpose, and why. acap check lists them with --known.
NOT_SAVED = {
    "raw_response_completed": "token counts the usage records repeat",
    "agent_reasoning_raw_content": "hidden reasoning",
    "reasoning": "encrypted reasoning without a visible summary",
    "Reasoning": "encrypted reasoning without a visible summary",
}
# Fields the archive leaves out: IDs, accounts, encrypted reasoning, and settings Codex sends with every turn.
# Any other field is new, and all-work mode keeps it.
LEFT_OUT = set("""type id state full payload item encrypted_content raw_content content summary output result error
    internal_chat_message_metadata_passthrough status thread_settings settings call_id completed_at_ms started_at_ms
    content_token_count client_id delivery questions
    file_system_sandbox_policy timezone current_date collaboration_mode active_permission_profile multi_agent_version
    root_turn_id permission_profile comp_hash workspace_roots approvals_reviewer realtime_active cyber_access_program
    disabled_plugin_ids thread_token_usage turn_token_usage session_id started_at completed_at time_to_first_token_ms
    last_agent_message service_tier personality guardian_retention reasoning_summary requested_approvals_reviewer
    multi_agent_mode realtime environments_instructions apps_instructions context_window_guidance persistent_mode
    skills orchestrator_skills permissions git_attribution multi_agent_usage_hint agents_md environments
    plugins_instructions managed_developer_instructions host_skills model_catalog_change model_catalog tools
    top_level_tools command_sessions base_instructions creator_user_id account_scoped creator_account_id cwd
    replacement_history response turn_id thread_id text_elements memory_citation codex_error_info
    process_id command parsed_cmd source interaction_input aggregated_output formatted_output""".split())


def fields(data, names):
    return {k: data[k] for k in names.split() if data.get(k) is not None}


def database(home, name, stack, counts):
    family = name.split("_")[0]
    found = None
    for folder in (home, home / "sqlite"):
        if linked(folder) or (folder.exists() and not folder.is_dir()):
            counts["unsafe_file"] += 1
            return
        # An absent optional store is normal; a successor is not absence.
        if not folder.is_dir():
            continue
        for candidate in folder.iterdir():
            if (candidate.name != name and candidate.name.startswith(family + "_")
                    and candidate.suffix in (".sqlite", ".db", ".sqlite3")):
                counts["unknown_" + family + "_version"] += 1
        path = folder / name
        files = [path.with_name(name + ext) for ext in ("", "-wal", "-shm", "-journal")]
        if any(linked(p) or (p.exists() and not single_file(p))
               for p in files):
            counts["unsafe_file"] += 1
            return
        if path.is_file():
            if found is not None:
                counts["ambiguous_" + family + "_store"] += 1
                return
            found = path
    if found is None:
        return
    db = stack.enter_context(closing(sqlite3.connect(found.as_uri() + "?mode=ro", uri=True)))
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA temp_store=MEMORY")
    db.execute("BEGIN")
    return db


def rows(db, table, names):
    # The same tables gained columns and moved between stores over time.
    if db is None:
        return
    columns = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
    keys = [k for k in names.split() if k in columns]
    if keys and names.split()[0] in keys:
        for row in db.execute(f"SELECT {','.join(keys)} FROM {table}"):
            yield dict(row)


UUID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
FILENAME = re.compile(rf"({UUID})(?:_({UUID}))?\.jsonl(?:\.zst)?$", re.I)


def rollouts(home, counts):
    for folder in (home / "sessions", home / "archived_sessions"):
        if linked(folder):
            counts["unsafe_file"] += 1
            continue
        for path in store_files(folder, counts):
            if path.name == ".DS_Store":
                continue
            if not path.name.startswith("rollout-") or not path.name.endswith((".jsonl", ".jsonl.zst")):
                counts["unsupported_rollout"] += 1
                continue
            try:
                stat = path.lstat()
                if stat.st_nlink != 1:
                    counts["unsafe_file"] += 1
                    continue
                # A live plain file supersedes its compressed sibling until rotation.
                plain = path.with_suffix("")
                if path.suffix == ".zst" and plain.is_file() and plain.stat().st_size:
                    continue
                if stat.st_size:
                    yield path
                elif not Path(str(path) + ".zst").is_file():
                    counts["empty_rollout"] += 1
            except OSError:
                counts["unreadable_stream"] += 1


def records(path, counts, **checks):
    for line, row in json_rows(path, counts, **checks):
        if BROKEN in row:
            yield line, line - 1, None, BROKEN, row
            continue
        if "payload" in row:
            origin, body = row.get("type"), row["payload"]
        elif line == 1 and "id" in row and "type" not in row:
            origin, body = "session_meta", row
        elif "record_type" in row:
            origin, body = "legacy_state", row
        else:
            origin, body = "response_item", row
        seq = row.get("ordinal", line - 1)
        if type(seq) is not int or not 0 <= seq < 2**63:
            seq = line - 1
        if not isinstance(body, dict) or not isinstance(origin, str):
            origin, body = "unknown", row  # Nothing decodes this. It is saved as it is.
        elif new := row.keys() - {"type", "payload", "timestamp", "ordinal", "metadata"} if "payload" in row else ():
            body = {**body, **{f"row.{k}": row[k] for k in new}}
        yield line, seq, row.get("timestamp"), origin, body


@dataclass
class Page:
    path: Path
    blocks: list
    page: str
    start: int
    end: int
    directory: str
    meta: dict
    parent: str | None


def context(origin, body):
    if origin == "event_msg" and body.get("type") == "thread_settings_applied":
        return body.get("thread_settings", body.get("settings", body))
    if origin == "world_state":
        return body.get("state", body)
    if origin in ("session_meta", "turn_context", "legacy_state"):
        return body
    return {}


def located(data, scope):
    if scope.all_work:
        return True
    if not isinstance(data, dict):
        return False
    roots = data.get("runtime_workspace_roots") or []
    return (isinstance(roots, list) and all(scope.allows(root) for root in roots)
            and ("cwd" not in data or scope.allows(data["cwd"])))


def inspect(path, threads, edges, scope, counts):
    """Check the entire location history before admitting a thread or its relays."""
    blocks = []
    stream = records(path, counts, record=blocks)
    line, start, created, origin, header = next(stream, (None,) * 5)
    if (line != 1 or origin != "session_meta" or not isinstance(header.get("id"), str)
            or not re.fullmatch(r"[A-Za-z0-9_-]+", header["id"]) or hold(header["id"], scope, threads)):
        counts["unknown_header"] += 1
        return None, None
    sid = header["id"]
    name = FILENAME.search(path.name)
    if name and name[1] != sid:
        counts["conflicting_id"] += 1
        return sid, None
    page = name[2] if name else None
    state = threads.get(sid, {})
    directory = header.get("cwd")
    if directory and not scope.allows(directory):
        counts["excluded_sessions"] += 1
        return sid, None
    boundary = header.get("subagent_history_start_ordinal") or 0
    if type(boundary) is not int or boundary < 0:
        counts["unresolved_replay"] += 1
        return sid, None
    source = header.get("source")
    sub = source.get("subagent") if isinstance(source, dict) else None
    spawn = sub.get("thread_spawn") if isinstance(sub, dict) else None
    parents = [p for p in (header.get("parent_thread_id"), edges.get(sid),
                           spawn.get("parent_thread_id") if isinstance(spawn, dict) else None) if p]
    if any(not isinstance(p, str) or p != parents[0] for p in parents):
        counts["conflicting_parent"] += 1
        return sid, None
    meta = fields(header, "timestamp originator cli_version model_provider thread_source history_mode "
                          "agent_nickname agent_role agent_path subagent_history_start_ordinal "
                          "forked_from_id history_base runtime_workspace_roots context_window git session_id")
    meta.setdefault("timestamp", created)
    if isinstance(source, str):
        meta["source"] = source
    elif isinstance(spawn, dict):
        meta.update(fields(spawn, "agent_nickname agent_role agent_path depth"))
        meta["source"] = "thread_spawn"
    elif sub:
        meta["source"] = sub.get("other") if isinstance(sub, dict) else sub

    if not located(header, scope) or not located(state, scope):
        counts["unknown_location"] += 1
        return sid, None
    end = start
    for _, seq, _, origin, body in stream:
        if seq != end + 1:
            counts["ordinal_discontinuity"] += 1
        end = seq
        if seq < boundary:
            continue
        if origin == "session_meta" and body.get("id") != sid:
            counts["unresolved_replay"] += 1
            return sid, None
        data = context(origin, body)
        if not located(data, scope):
            counts["unknown_location"] += 1
            return sid, None
        directory = directory or data.get("cwd")
    directory = directory or state.get("cwd")
    if not directory or hold(directory, scope, threads):
        counts["unknown_location"] += 1
        return sid, None
    return sid, Page(path, blocks, page or "", start, end, directory, meta, parents[0] if parents else None)


def whole(path):
    """Admit a rollout whose header we can't follow. Only for all-work mode."""
    blocks = []
    rows = list(records(path, Counter(), record=blocks))
    header = rows[0][4] if rows else {}
    name = FILENAME.search(path.name)
    sid = header.get("id") if isinstance(header.get("id"), str) else name and name[1]
    directory = header.get("cwd") if isinstance(header.get("cwd"), str) else ""
    page = name[2] if name and name[2] else ""
    return Page(path, blocks, page, 0, 2**63, directory, {"id": sid, "timestamp": header.get("timestamp")}, None)


def locations(home, threads, edges, scope, counts, prior):
    allowed = defaultdict(dict)
    rejected = set()
    for path in rollouts(home, counts):
        try:
            sid, page = inspect(path, threads, edges, scope, counts)
        except OSError:
            counts["unreadable_stream"] += 1
            continue
        except BAD_DATA:
            if not scope.all_work:
                raise
            sid = page = None
        if scope.all_work:
            page = page or whole(path)
            sid = page.meta.get("id") or sid or path.name
            if page.page in allowed[sid]:
                counts["duplicate_rollout"] += 1
                page.page = path.name
            allowed[sid][page.page] = page
            continue
        if page is None:
            rejected.add(sid)
        elif page.page in allowed[sid]:
            rejected.add(sid)
            counts["duplicate_rollout"] += 1
        else:
            allowed[sid][page.page] = page
    for sid in rejected:
        allowed.pop(sid, None)
    for sid in threads.keys() - allowed.keys() - rejected:
        if scope.allows(threads[sid].get("cwd")):
            counts["missing_rollout"] += 1

    # Forks can carry a source prefix with no delimiter. Spawns with a known
    # history boundary have their own independently admissible work after it.
    def unresolved(page):
        if scope.all_work:
            return False
        if page.parent and page.meta.get("subagent_history_start_ordinal"):
            return False
        base = page.meta.get("history_base") or {}
        return not isinstance(base, dict) or any(
            ref is not None and (not isinstance(ref, str) or ref not in allowed)
            for ref in (page.meta.get("forked_from_id"), base.get("thread_id")))

    while missing := [s for s, pages in allowed.items() if any(map(unresolved, pages.values()))]:
        for sid in missing:
            del allowed[sid]
            counts["unresolved_fork"] += 1
    if missing := prior - allowed.keys():
        counts["previously_saved_now_unavailable"] = len(missing)
    return allowed


def projects(db, scope, allowed, counts):
    roots = defaultdict(list)
    for root in rows(db, "project_roots", "project_id path position"):
        roots[root["project_id"]].append(root)
    for info in rows(db, "projects", "id name metadata position created_at_ms updated_at_ms"):
        group = roots[info["id"]]
        if not scope.all_work:
            if not group or any(not isinstance(r.get("path"), str) or not r["path"] for r in group):
                counts["unknown_project"] += 1
                continue
            allowed_roots = [scope.allows(r["path"]) for r in group]
            if not any(allowed_roots):
                continue
            if not all(allowed_roots):
                counts["unknown_project"] += 1
                continue
        info["roots"] = sorted(group, key=lambda r: r.get("position", r["path"]))
        try:
            if info.get("metadata"):
                info["metadata"] = json.loads(info["metadata"])
            info, _, reason = screened(info, scope, lambda v: screen(v, scope, allowed))
            if reason:
                counts[reason] += 1
            else:
                yield Event("", info["id"], -1, "project", -1, info)
        except (ValueError, TypeError, RecursionError):
            counts["unreadable"] += 1


def references(value, scope, allowed):
    """Codex carries thread references in fields, status-map keys and user XML."""
    if isinstance(value, dict):
        if value.get("type") in ("reasoning_text", "raw_reasoning", "encrypted_reasoning"):
            return "opaque"
        for key, field in value.items():
            if field is None:
                continue
            name = key.lower().replace("_", "")
            if not scope.all_work:
                if name.endswith(("threadid", "agentid")) or name == "forkedfromid":
                    if not isinstance(field, str) or field not in allowed:
                        return "relay"
                if name.endswith(("threadids", "agentids")):
                    if not isinstance(field, list) or any(ref not in allowed for ref in field):
                        return "relay"
                if key in ("status", "statuses", "agents_states") and isinstance(field, dict):
                    if field.keys() - allowed.keys():
                        return "relay"
            if name in ("encryptedcontent", "rawcontent", "rawreasoning", "providerreplay",
                        "replacementhistory", "rawresponse", "native", "providermetadata",
                        "encryptedreasoning", "signature"):
                return "opaque"
            if reason := references(field, scope, allowed):
                return reason
    elif isinstance(value, list):
        for part in value:
            if reason := references(part, scope, allowed):
                return reason
    elif isinstance(value, str) and not scope.all_work and "<subagent_notification" in value:
        for block in value.split("<subagent_notification")[1:]:
            try:
                notice = json.loads(block.split(">", 1)[1].split("</subagent_notification>", 1)[0])
                if notice.get("agent_id") not in allowed or references(notice, scope, allowed):
                    return "relay"
            except (ValueError, IndexError, AttributeError, TypeError):
                return "relay"
    elif isinstance(value, float) and not math.isfinite(value):
        return "unreadable"
    elif isinstance(value, bytes):
        return "unreadable"


def screen(value, scope, allowed, directory=None):
    try:
        return hold(value, scope, allowed, directory) or references(value, scope, allowed)
    except (ValueError, TypeError, RecursionError):
        return "unreadable"


CALLS = {"function_call", "custom_tool_call", "mcp_call", "computer_call", "image_generation_call",
         "web_search_call", "tool_search_call", "local_shell_call"}
RESULTS = {"function_call_output", "custom_tool_call_output", "mcp_call_output", "computer_call_output",
           "tool_search_output"}
TOOL_EVENTS = {"exec_command", "patch_apply", "web_search", "mcp_tool_call", "image_generation"}


def decode(origin, body):
    """Project visible native fields. Never pass through a provider response or replacement history."""
    tag = body.get("type")
    if origin in ("turn_context", "world_state", "legacy_state", "session_meta"):
        state = body.get("state", body) if origin == "world_state" else body
        yield "metadata", fields(state, "record_type cwd turn_id model effort summary personality "
                                        "approval_policy sandbox_policy runtime_workspace_roots cli_version")
    elif origin == "token_usage_record":
        yield "metadata", fields(body, "response_id thread_id turn_id usage model")
    elif origin == "inter_agent_communication_metadata":
        yield "metadata", fields(body, "sender_thread_id receiver_thread_id receiver_thread_ids "
                                       "thread_id turn_id call_id message_id")
    elif origin == "compacted" or tag == "compaction":
        yield "compaction", fields(body, "type id message summary window_number")
    elif origin == "realtime_item" and tag == "transcript_segment":
        yield "message", fields(body, "type role text content start_ms end_ms")
    elif origin == "response_item":
        if tag in ("message", "agent_message"):
            yield "message", fields(body, "type id role phase content author recipient sender_thread_id")
        elif tag == "reasoning":
            if body.get("summary"):
                yield "thinking", fields(body, "type id summary")
        elif tag in CALLS:
            yield "tool_call", fields(body, "type id call_id namespace name server_label arguments input "
                                            "action execution status revised_prompt")
            if body.get("output") is not None or body.get("result") is not None or body.get("error"):
                yield "tool_result", fields(body, "type id call_id name output result error status")
        elif tag in RESULTS:
            yield "tool_result", fields(body, "type id call_id name output tools status error success")
        elif tag in ("additional_tools", "configuration_update"):
            yield "metadata", fields(body, "type id role tools reasoning model effort")
        else:
            raise ValueError
    elif origin == "event_msg":
        if tag in ("agent_message", "user_message"):
            yield "message", fields(body, "type message images local_images phase kind")
        elif tag == "agent_reasoning":
            yield "thinking", fields(body, "type text")
        elif tag in ("error", "stream_error", "turn_aborted"):
            yield "error", fields(body, "type message code reason turn_id duration_ms")
        elif tag in ("item_completed", "item_started"):
            item = body["item"]
            if item["type"] == "Reasoning":
                if item.get("summary_text"):
                    yield "thinking", fields(item, "id type summary_text")
            elif item["type"] in ("UserMessage", "AgentMessage", "Plan"):
                yield "message", fields(item, "type id content text phase")
            elif item["type"] in ("CommandExecution", "FileChange", "McpToolCall", "WebSearch",
                                  "ImageGeneration", "DynamicToolCall", "CollabAgentToolCall"):
                yield "tool_call" if tag == "item_started" else "tool_result", item
            elif item["type"] == "ContextCompaction":
                yield "compaction", fields(item, "type id")
            elif item["type"] in ("Extension", "SubAgentActivity", "ImageView"):
                yield "metadata", item
            else:
                raise ValueError
        elif tag.endswith(("_begin", "_end")) and tag.rpartition("_")[0] in TOOL_EVENTS:
            yield "tool_call" if tag.endswith("_begin") else "tool_result", body
        elif tag == "thread_settings_applied":
            # Permission profiles contain abstract paths (e.g. the read-only
            # sandbox root). They do not say where the thread ran.
            settings = context(origin, body)
            yield "metadata", {"type": tag, **fields(settings, "model model_provider_id approval_policy "
                                                      "approvals_reviewer cwd runtime_workspace_roots "
                                                      "active_permission_profile reasoning_effort")}
        elif tag.startswith("collab_") or tag in ("sub_agent_activity", "thread_goal_updated",
                "thread_name_updated", "task_started", "thread_rolled_back", "token_count",
                "context_compacted"):
            yield "metadata", body
        elif tag == "task_complete":
            yield "metadata", fields(body, "type turn_id duration_ms")
        elif tag not in ("agent_reasoning_raw_content", "raw_response_completed"):
            raise ValueError
    else:
        raise ValueError


def tool_hold(body, scope, allowed, directory):
    for key in ("arguments", "output"):
        data = body.get(key)
        if isinstance(data, str) and data.lstrip().startswith(("{", "[")):
            try:
                data = json.loads(data)
            except ValueError:
                data = None
            if reason := screen(data, scope, allowed, directory):
                return reason
        if not scope.all_work and key == "arguments" and body.get("name") in ("wait", "wait_agent", "send_input",
                                                                               "resume_agent", "close_agent"):
            ids = data.get("ids", [data.get("id")]) if isinstance(data, dict) else []
            if not isinstance(ids, list) or not ids or any(i not in allowed for i in ids):
                return "relay"


def conversation(sid, page, scope, allowed, counts, untrusted, blocked):
    directory = page.directory
    # First pass already counted malformed lines. Keep physical positions stable
    # across a bad line, an in-place edit, compression and archival.
    second = Counter()
    broken, last = {}, 0
    for line, seq, created, origin, body in records(page.path, second, verify=page.blocks, broken=scope.all_work):
        if origin == BROKEN:
            broken[line] = body[BROKEN]
            continue
        last = line
        if line > 1 and not scope.all_work and seq < page.meta.get("subagent_history_start_ordinal", 0):
            continue
        data = context(origin, body)
        if not scope.all_work and (
                seq > page.end or not located(data, scope)
                or (origin == "session_meta" and body.get("id") != sid)
                or (line == 1 and origin != "session_meta")):
            counts["changed_during_scan"] += 1
            break
        if isinstance(data, dict):
            directory = data.get("cwd", directory)
        if line == 1 and origin == "session_meta":
            continue
        tag = body.get("type")
        item = body.get("item") if isinstance(body.get("item"), dict) else {}
        call = body.get("call_id") or item.get("id") or body.get("id")
        call = call if isinstance(call, str) else None
        if not scope.all_work and origin == "response_item" and tag == "agent_message":
            if body.get("sender_thread_id", body.get("author")) not in allowed:
                counts["relay"] += 1
                continue
        if not scope.all_work and untrusted and (body.get("role") == "user" or tag == "user_message"
                          or item.get("type") == "UserMessage" or origin == "compacted"):
            counts["relay"] += 1
            continue
        detail = {"type": origin, "created": created, "line": line}
        try:
            parts = list(decode(origin, body))
        except BAD_DATA:
            counts["unreadable"] += 1
            new, _, reason = screened(withhold(body), scope, lambda v: screen(v, scope, allowed, directory))
            if not scope.all_work and (reason in ("relay", "location") or call in blocked):
                counts[reason or "held_tool"] += 1
                continue
            new = {"withheld": reason} if scope.all_work and reason else unread(new, scope)
            yield Event(sid, page.page or "rollout", line - 1, "unknown", seq,
                        {**detail, "payload": {"type": tag if isinstance(tag, str) else None}, "not_understood": new})
            continue
        detail.update(fields(body, "turn_id thread_id call_id sender_thread_id receiver_thread_id "
                                   "receiver_thread_ids agent_id source_thread_id parent_thread_id"))
        if tag in ("item_started", "item_completed"):
            detail["event"] = tag
            detail.update(fields(item, "sender_thread_id agent_id source_thread_id"))
        if call and any(kind in ("tool_call", "tool_result") for kind, _ in parts):
            detail["call_id"] = call
        if scope.all_work and parts:
            seen = LEFT_OUT.union(detail, *(payload for _, payload in parts))
            if new := {k: v for obj in (body, item, data) if isinstance(obj, dict) for k, v in obj.items()
                       if v is not None and k not in seen}:
                counts["unknown_field"] += 1
                detail["not_understood"] = withhold(new)

        def check(value):
            detail, parts = value
            reason = "held_tool" if call in blocked else screen(detail, scope, allowed, directory)
            for (kind, _), payload in zip(kinds, parts):
                policy = scope.tools if kind in ("tool_call", "tool_result") else scope
                reason = reason or screen(payload, policy, allowed, directory)
                if kind in ("tool_call", "tool_result"):
                    reason = reason or tool_hold(payload, policy, allowed, directory)
            return reason

        kinds = parts
        (detail, payloads), masked, reason = screened([detail, [p for _, p in parts]], scope, check)
        if reason:
            if call:
                blocked.add(call)
            counts[reason] += 1
            if scope.all_work:
                yield Event(sid, page.page or "rollout", line - 1, "unknown", seq,
                            {"type": origin, "created": created, "line": line, "not_understood": {"withheld": reason}})
            continue
        if masked:
            detail["credential_masked"] = True
            is_tool = any(kind in ("tool_call", "tool_result") for kind, _ in parts)
            counts["masked_tool" if is_tool else "masked_message"] += 1
        for (kind, _), payload in zip(kinds, payloads):
            slot = "result" if kind == "tool_result" and len(parts) > 1 else ""
            yield Event(sid, page.page or "rollout", line - 1, kind, seq, {**detail, "payload": payload}, slot)
    for line, data in damaged(broken, last):
        yield Event(sid, page.page or "rollout", line - 1, "unknown", line - 1, data)
    for key in ("changed_during_scan", "unreadable_stream", "unsafe_file"):
        if second[key]:
            counts[key] += second[key]


def read(path: Path, scope: Scope, counts: Counter, prior: set[str]):
    with ExitStack() as stack:
        routing = Counter()
        state = database(path, "state_5.sqlite", stack, routing)
        tables = set()
        if state is not None:
            tables = {r[0] for r in state.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
            for table, required in (("threads", {"id", "cwd"}),
                                    ("thread_spawn_edges", {"child_thread_id", "parent_thread_id"})):
                if table == "thread_spawn_edges" and table not in tables:
                    continue
                if not required.issubset(r[1] for r in state.execute(f"PRAGMA table_info({table})")):
                    routing["unsupported_state_schema"] += 1
        # Unknown routing can hide a relocation or a fork. A missing memory
        # database, on the other hand, need not block independent transcripts.
        counts.update(routing)
        if routing and not scope.all_work:
            return
        if state is None and not any((path / name).is_dir() for name in ("sessions", "archived_sessions")):
            raise ValueError("Codex store not found")
        threads = {r["id"]: r for r in rows(state, "threads", "id cwd project_id title name model "
                   "created_at updated_at archived git_branch git_sha memory_mode reasoning_effort")}
        edges = {r["child_thread_id"]: r.get("parent_thread_id") for r in
                 rows(state, "thread_spawn_edges", "child_thread_id parent_thread_id")}
        allowed = locations(path, threads, edges, scope, counts, prior)
        titles = {}
        index = path / "session_index.jsonl"
        if index.is_file():
            for _, row in json_rows(index, counts):
                if isinstance(row.get("id"), str) and row["id"] in allowed and row.get("thread_name"):
                    titles[row["id"]] = row["thread_name"]

        project_ids = set()
        for project in projects(state, scope, allowed, counts):
            project_ids.add(project.item_id)
            yield project
        untrusted = set()
        for sid, pages in allowed.items():
            blocked = set()
            ordered = sorted(pages.values(), key=lambda p: (p.start, p.page))
            if "" not in pages:
                counts["missing_page"] += 1
            for n, page in enumerate(ordered):
                meta = dict(page.meta, directory=page.directory, rollout=page.path.relative_to(path).as_posix())
                if page.parent in allowed:
                    meta["parent_id"] = page.parent
                elif (page.parent or meta.get("source") in ("guardian", "review", "thread_spawn")
                      or meta.get("thread_source") in ("subagent", "guardian_review")):
                    untrusted.add(sid)
                    counts["relay"] += 1
                if not n:
                    state_row = threads.get(sid, {}).copy()
                    if state_row.get("project_id") in project_ids:
                        meta["project_id"] = state_row["project_id"]
                    else:
                        state_row.pop("project_id", None)
                    if sid in untrusted:
                        state_row.pop("title", None)
                        state_row.pop("name", None)
                    elif sid in titles:
                        meta["title"] = titles[sid]
                    if state_row:
                        meta["thread"] = state_row
                for key, value in list(meta.items()):
                    value, _, reason = screened({key: value}, scope,
                                                lambda v: screen(v, scope, allowed, page.directory))
                    if reason:
                        counts[reason] += 1
                        del meta[key]
                    else:
                        meta.update(value)
                if n:
                    yield Event(sid, page.page, -1, "metadata", page.start, meta)
                else:
                    counts["sessions"] += 1
                    yield Event(sid, "", -1, "session", -1, meta)
                yield from conversation(sid, page, scope, allowed, counts, sid in untrusted, blocked)

        for name, table, kind, required, columns in (
            ("memories_1.sqlite", "stage1_outputs", "memory", "raw_memory",
             "thread_id source_updated_at raw_memory rollout_summary rollout_slug generated_at"),
            ("goals_1.sqlite", "thread_goals", "goal", "objective",
             "thread_id goal_id objective status token_budget tokens_used created_at_ms updated_at_ms"),
        ):
            store = database(path, name, stack, counts)
            if store is None and table not in tables:
                continue
            names = {r[1] for r in (store or state).execute(f"PRAGMA table_info({table})")}
            if not {"thread_id", required} <= names:
                counts["unsupported_" + name.split("_")[0] + "_schema"] += 1
                continue
            for data in rows(store or state, table, columns):
                sid = data.get("thread_id")
                if not scope.all_work and (sid not in allowed or sid in untrusted):
                    counts["unresolved_" + kind] += 1
                    continue
                data, _, reason = screened(data, scope, lambda v: screen(v, scope, allowed))
                if reason:
                    counts[reason] += 1
                else:
                    yield Event(sid, table, -1, kind, -1, data)
