"""Claude Code JSONL. Checked 2026-12-18: CLI 2.1.347, Windows Desktop logs through 2.1.345.

Point at ~/.claude/projects (all transcripts, including Desktop), or at
claude-code-sessions to select Desktop's cliSessionId pointers. For pointers
we look for projects beside the pointer root, or in the same profile's
.claude under macOS Library/Application Support/Claude, Linux .config/Claude
or Windows AppData/Local/Claude-Data/<package>. Only a transcript's own
tool-results spool can supply detached output.
"""
import base64
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from hashlib import sha256
import json
import math
from pathlib import Path
import re
from typing import Iterator

from ..archive import Event
from ..scope import Scope, damaged, hold, mask_credentials, screened, unread, withhold
from .streams import BROKEN, json_rows, linked, native_bytes, store_files


# Rows that are left out on purpose, and why. acap check lists them with --known.
NOT_SAVED = {
    "call-started": "repeats the tool call that follows it",
    **dict.fromkeys(("api-request", "api-request-blob", "api-request-shape", "api-request-route", "data-flow-records",
                     "data-flow-incomplete", "atis-latch"),
                    "the request to the provider: the saved messages again, with Claude Code's own system prompt"),
    **dict.fromkeys(("file-history-snapshot", "file-history-delta"), "an index of undo copies; the edits are saved"),
    **dict.fromkeys(("last-prompt", "tools-used", "cost-state", "denial-counts"), "a running total of saved records"),
    **dict.fromkeys(("bridge-session", "session-owner", "artifact-autoreact-ledger"), "accounts and app state"),
}
NOT_SAVED_ATTACHMENTS = {
    "credential_org": "names the account", "thinking_drop": "a note on provider replay",
    "prompt_snapshot": "the provider's prompt", "deferred_tools_record": "a list of available tools",
    "total_tokens_reminder": "a token count", "structured_output": "repeats the tool result",
}
# Fields the archive leaves out: IDs, accounts, provider replay, timing, and what the rendered text repeats.
# Any other field is new, and all-work mode keeps it.
LEFT_OUT = {
    "row": """type sessionId session_id uuid message attachment toolUseResult metadata userType agentId requestId requestRef
        apiBlockIndex dataFlowOn serverClassifierRequest serverClassifierContext advisorModel madeBy slug
        promptCacheRequested toolInputStreamMs wireToolInputs wireIngestContext staysIfReplyIsCut attributionMcpServer
        attributionMcpTool attributionSkill isAbortedMidStream apiErrorType failedResponseHadNoToolCall error rendered
        renderedRole renderedBesideToolResult promptId turnPosition turnPromptId promptSource toolResultScreened
        sandboxed rowSource queueSkipAttachments queueSkipSlashCommands sentAtMs toolInputInvalid toolResultRemedy
        turnAttributionKey hostSaysNotTyped mcpCallNotReadOnly toolCallEnded toolDenialBeforeRun interruptedByCancel
        ownNote turnCompanion toolResultWriteKind imagePasteIds sourceToolUseID messageCount retryInMs source
        deliveryId commandUuid reason isCompactSummary worktreePath projectPath parentAgentId""".split(),
    "message": """role model id stop_reason usage content input_transformations stop_sequence stop_details
        context_management type container diagnostics""".split(),
    "block": "caller signature thinking text summary data source toolUseResult citations cache_control".split(),
    "attachment": """filename snapshot changes identity text content date changed names digests skillCount isInitial
        timestamp rowSource delivery_id source_uuid inlinedImagePaths addedLines builtInPluginTypes builtInTypes
        showConcurrencyNote addedTypes removedTypes bashFirstSteer finishExposedWork autoModeConsentFlow steerOnly
        stopOwnProgramsOnly bypass approvalWording bashFirst slowTurn onlyAsSystemMessage addedNames wireHiddenNames
        failedMcpServers removedNames surfacedDefinitions readdedNames pendingMcpServers surfacedNames
        needsAuthMcpServers snippet rereadEntry addedBlocks sendUserFileHint managedCommit pr url commit managedPr
        context""".split(),
}
DETAIL = ("type timestamp version cwd gitBranch entrypoint parentUuid logicalParentUuid "
          "isSidechain isMeta turnOrigin origin permissionMode permissionDecision "
          "sourceToolAssistantUUID toolDenialKind apiErrorStatus isApiErrorMessage "
          "parentSessionId childSessionId sourceSessionId childAgentId sourceAgentId "
          "thinkingDisplay thinkingDurationMs effort perTurnEffort requestedModel "
          "costUSD durationMs")


def new_fields(row, block, saved):
    """Fields that are neither saved nor knowingly left out."""
    parts = {"row": row, "message": row.get("message"), "attachment": row.get("attachment"), "block": block}
    return {f"{part}.{name}": value for part, obj in parts.items() if isinstance(obj, dict) for name, value in obj.items()
            if name not in saved and name not in LEFT_OUT[part]}


BAD_DATA = (AttributeError, KeyError, TypeError, ValueError, RecursionError)
UNREAD = ("unknown", None)  # Something new. Save it as it is.


def identifier(value):
    return isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_-]+", value)


def pick(obj, names):
    return {k: obj[k] for k in names.split() if k in obj}


def entries(folder, counts):
    try:
        if linked(folder):
            counts["unsafe_file"] += 1
        elif folder.is_dir():
            for path in sorted(folder.iterdir()):
                if linked(path) or (path.is_file() and path.stat().st_nlink != 1):
                    counts["unsafe_file"] += 1
                else:
                    yield path
    except OSError:
        counts["unreadable"] += 1


def sidecar(path, counts):
    try:
        if path.is_file() and not path.is_symlink():
            obj = json.loads(native_bytes(path))
            if isinstance(obj, dict):
                return obj
    except (ValueError, OSError, RuntimeError):
        pass
    counts["unreadable"] += 1
    return {}


def projects_root(path):
    if path.name != "claude-code-sessions":
        return path
    projects = path.parent / "projects"
    if not projects.is_dir():
        home = path.parent
        for suffix in (("Library", "Application Support", "Claude"), (".config", "Claude"),
                       ("AppData", "Local", "Claude-Data", home.name)):
            if home.parts[-len(suffix):] == suffix:
                home = home.parents[len(suffix) - 1]
                break
        projects = home / ".claude" / "projects"
    return projects


def desktop(path, scope, counts):
    pointers = {}
    for file in store_files(path, counts):
        if file.suffix != ".json":
            counts["unsupported_pointer"] += 1
            continue
        row = sidecar(file, counts)
        if not row or row.get("scheduledTasks") == []:
            continue
        sid = row.get("cliSessionId")
        if (row.get("recordKind", "ccd") != "ccd" or row.get("sessionId") != file.stem
                or not identifier(file.stem) or not identifier(sid) or sid in pointers
                or row.get("lastAssistantCliSessionId", sid) not in (None, sid)
                or row.get("priorCliSessionIds")):
            counts["unresolved_pointer"] += 1
            if identifier(sid):
                pointers[sid] = None
            continue
        locations = [row.get("cwd"), *(row[k] for k in (
            "originCwd", "gitAnchorsFolderRealpath", "worktreePath") if row.get(k))]
        folder = row.get("folderPlace")
        if isinstance(folder, dict):
            locations.extend(folder[k] for k in ("realPath", "cwd") if k in folder)
        if not all(map(scope.allows, locations)):
            counts["excluded_sessions"] += 1
            pointers[sid] = None
            continue
        pointers[sid] = pick(row, "recordKind sessionId cliSessionId cwd originCwd title model effort "
                                 "createdAt lastActivityAt isArchived permissionMode postTurnSummary "
                                 "spawnedFrom forkedFromSessionId sideSessionNotes queuedSideSessionNotes")
        if isinstance(row.get("spawnedFrom"), dict):
            pointers[sid]["spawnedFrom"] = pick(row["spawnedFrom"], "sessionId sideSession")
    return pointers


@dataclass
class Log:
    path: Path
    project: Path
    owner: str
    agent: str = ""
    run: str = ""
    directory: str = ""
    meta: dict = field(default_factory=dict)
    sources: set = field(default_factory=set)
    blocks: list = field(default_factory=list)

    @property
    def sid(self):
        if not self.agent:
            return self.owner
        # A worker can survive its excluded parent. Do not expose the parent's
        # native ID in that case, or rename the worker when policy changes.
        group = sha256(f"{self.owner}/{self.run}".encode(errors="surrogatepass")).hexdigest()[:24]
        return f"agent-{self.agent}:{group}"


def discover(project, counts):
    for p in entries(project, counts):
        if p.name == ".DS_Store":
            continue
        if p.suffix == ".jsonl":
            if p.stem.startswith("agent-"):  # legacy layout
                owner = next((r["sessionId"] for _, r in json_rows(p, Counter())
                              if identifier(r.get("sessionId"))), "")
                log = Log(p, project, owner, p.stem[6:])
            else:
                log = Log(p, project, p.stem)
            yield log
        elif p.is_file() and p.name != "sessions-index.json" and not p.name.endswith(".meta.json"):
            counts["unsupported_transcript"] += 1
        elif p.is_dir() and p.name != "memory":
            agents = p / "subagents"
            for worker in entries(agents, counts):
                if worker.name == ".DS_Store":
                    continue
                if worker.match("agent-*.jsonl"):
                    yield Log(worker, project, p.name, worker.stem[6:])
                elif worker.name == "workflows":
                    for run in entries(worker, counts):
                        for file in entries(run, counts):
                            if file.name == ".DS_Store":
                                continue
                            if file.match("agent-*.jsonl"):
                                yield Log(file, project, p.name, file.stem[6:], run.name)
                            elif file.name == "journal.jsonl":
                                yield Log(file, project, p.name, run=run.name)
                            elif not file.name.endswith((".meta.json", ".prefix.json")):
                                counts["unsupported_transcript"] += 1
                elif worker.name == "model-calls" and worker.is_dir():
                    continue
                elif not worker.name.endswith((".meta.json", ".prefix.json")):
                    counts["unsupported_transcript"] += 1


def locate(log, scope, counts):
    """Only keep location/ownership evidence in memory, even for a long lead."""
    if not identifier(log.owner) or any(v and not identifier(v) for v in (log.agent, log.run)):
        return "unknown_location"
    locations = set()
    meta = log.path.with_suffix(".meta.json")
    if log.agent and (meta.exists() or meta.is_symlink()):
        log.meta = sidecar(meta, counts)
        if not log.meta:
            return "unknown_location"
        if log.meta.get("worktreePath"):
            locations.add(log.meta["worktreePath"])
    first = ""
    for _, row in json_rows(log.path, counts, record=log.blocks):
        if "agentId" in row and row["agentId"] != log.agent:
            return "unknown_location"
        if "parentAgentId" in row:
            if log.meta.setdefault("parentAgentId", row["parentAgentId"]) != row["parentAgentId"]:
                return "conflicting_parent"
        if "sessionId" in row and row["sessionId"] != log.owner:
            log.sources.add(row["sessionId"])
        elif "cwd" in row and not log.directory:
            log.directory = row["cwd"]
        if row.get("type") == "derived-from":
            for source in row["sessions"]:
                log.sources.add(source["id"])
        first = first or row.get("cwd")
        for key in ("cwd", "relocatedCwd", "projectPath", "worktreePath"):
            if key in row:
                locations.add(row[key])
    if not log.directory and log.agent:
        log.directory = first
    if not log.directory or not all(identifier(s) for s in log.sources):
        return "unknown_location"
    if not all(map(scope.allows, locations)):
        return "excluded_sessions"


def inventory(root, pointers, scope, counts):
    logs, journals = {}, []
    ambiguous, rejected = set(), set()
    occurrences = Counter()
    for project in entries(root, counts):
        if project.name == ".DS_Store":
            continue
        if not project.is_dir():
            counts["unsupported_transcript"] += 1
            continue
        before = counts["unsafe_file"] + counts["unsupported_transcript"]
        for log in discover(project, counts):
            if pointers is not None and not pointers.get(log.owner):
                ambiguous.add(project)
                continue
            if log.run and not log.agent:
                journals.append(log)
                continue
            if log.agent:
                occurrences[log.owner, log.agent] += 1
            try:
                reason = locate(log, scope, counts)
            except (TypeError, KeyError, ValueError):
                reason = "unknown_location"
            if scope.all_work:
                if log.sid in logs:
                    counts["duplicate_transcript"] += 1
                    continue
                if reason:  # Not a reason to skip it here. Record the whole file for the second pass.
                    log.blocks = []
                    deque(json_rows(log.path, Counter(), record=log.blocks), 0)
                    log.directory = log.directory if isinstance(log.directory, str) else ""
                    log.sources = set(filter(identifier, log.sources))
                logs[log.sid] = log
                continue
            if reason:
                counts[reason] += 1
                rejected.add(log.sid)
            if log.sid in logs:
                counts["duplicate_transcript"] += 1
                rejected.add(log.sid)
                ambiguous.update((project, logs[log.sid].project))
            logs[log.sid] = log
        if counts["unsafe_file"] + counts["unsupported_transcript"] != before:
            ambiguous.add(project)
    if pointers is not None:
        aliases = {p["sessionId"]: sid for sid, p in pointers.items() if p}
        for sid, pointer in pointers.items():
            if pointer and sid not in logs:
                counts["unresolved_pointer"] += 1
            elif pointer and sid not in rejected and pointer["cwd"] != logs[sid].directory:
                rejected.add(sid)
                counts["unknown_location"] += 1
            elif pointer and pointer.get("forkedFromSessionId"):
                logs[sid].sources.add(aliases.get(str(pointer["forkedFromSessionId"]), ""))
    for sid in rejected:
        ambiguous.add(logs.pop(sid).project)
    # A fork can carry a replayed prefix, unlike an ordinary worker.
    while missing := [s for s, log in logs.items() if not scope.all_work and not log.sources <= logs.keys()]:
        for sid in missing:
            ambiguous.add(logs.pop(sid).project)
            counts["unresolved_fork"] += 1
    return logs, journals, ambiguous, occurrences


def project_record(project, logs, ambiguous, scope, allowed, counts):
    # Encoding replaces punctuation with '-'; decoding a folder name alone
    # would invent an owner. Require a unique corroborating main transcript.
    owners = {log.directory for log in logs if not log.agent
              and re.sub("[^a-zA-Z0-9]", "-", log.directory) == project.name}
    index = project / "sessions-index.json"
    if index.is_file():
        original = sidecar(index, counts).get("originalPath")
        if original and (not scope.allows(original) or original not in owners):
            counts["unknown_project"] += 1
            owners.clear()
    directory = next(iter(owners)) if len(owners) == 1 else None
    if directory and not hold(directory, scope, allowed):
        yield Event("", directory, -1, "project", -1, {"worktree": directory})
    else:
        directory = None
    for file in entries(project / "memory", counts):
        if not file.is_file() or not scope.all_work and (not directory or ambiguous or file.suffix != ".md"):
            counts["unresolved_memory"] += 1
            continue
        try:
            data = {"project_id": directory or project.name, "name": file.name, "text": native_bytes(file).decode()}
        except (OSError, ValueError, RuntimeError):
            counts["unreadable"] += 1
            continue
        data, _, reason = screened(data, scope, lambda v: screen(v, scope, allowed, directory, set()))
        if reason:
            counts[reason] += 1
        else:
            yield Event("", data["project_id"], -1, "memory", -1, data, "memory:" + file.name)
    return directory


def media(block):
    source = block["source"]
    mime = source["media_type"]
    if (source.get("type") != "base64" or not isinstance(source["data"], str)
            or mime not in ("image/jpeg", "image/png", "image/webp", "image/gif", "application/pdf")
            or not base64.b64decode(source["data"], validate=True)):
        raise ValueError
    return {"type": block["type"], "source": pick(source, "type media_type data")}


def stub_media_blocks(value):
    """Replace validated base64 image/document blobs with compact sha256/size stubs."""
    if isinstance(value, dict):
        if value.get("type") in ("image", "document") and isinstance(value.get("source"), dict):
            src = value["source"]
            if src.get("type") == "base64" and isinstance(src.get("data"), str):
                raw = base64.b64decode(src["data"], validate=True)
                return {
                    **value,
                    "source": {
                        "type": "stub",
                        "media_type": src.get("media_type"),
                        "sha256": sha256(raw).hexdigest(),
                        "bytes": len(raw),
                    },
                }
        return {k: stub_media_blocks(v) for k, v in value.items()}
    if isinstance(value, list):
        return [stub_media_blocks(v) for v in value]
    return value


def content(block, row):
    if isinstance(block, str):
        block = {"type": "text", "text": block}
    typ = block["type"]
    if typ == "text" and isinstance(block["text"], str):
        kind = "error" if row.get("isApiErrorMessage") else "message"
        return ("compaction" if row.get("isCompactSummary") else kind), pick(block, "type text")
    if typ in ("thinking", "thinking_summary", "redacted_thinking"):
        if typ == "redacted_thinking":
            return None
        text = block.get("thinking") if typ == "thinking" else block.get("text")
        if not (isinstance(text, str) and text):
            text = block.get("summary")
        if isinstance(text, str) and text:
            kind_type = "thinking_summary" if (typ == "thinking_summary" or row.get("thinkingDisplay") == "summarized") else "thinking_text"
            return "thinking", {"type": kind_type, "text": text}
        return None
    if typ in ("image", "document"):
        return "media", media(block)
    if typ in ("tool_use", "server_tool_use") and isinstance(block["input"], dict):
        return "tool_call", pick(block, "type id name input")
    if typ.endswith("tool_result"):
        data = pick(block, "type tool_use_id content is_error")
        if "toolUseResult" in row:
            data["toolUseResult"] = row["toolUseResult"]
        return "tool_result", data
    if typ == "fallback":
        return "metadata", pick(block, "type from to")
    raise ValueError


def other(row):
    typ = row["type"]
    if typ in ("system", "error"):
        data = pick(row, "subtype content level retryAttempt maxRetries compactMetadata hookErrors")
        if "error" in row:
            error = row["error"]
            data["error"] = pick(error, "type message formatted") if isinstance(error, dict) else error
        if typ == "error" or row.get("subtype") == "api_error" or row.get("level") == "error":
            return "error", data
        return ("compaction" if row.get("subtype") == "compact_boundary" else "metadata"), data
    if typ == "attachment":
        att = row["attachment"]
        if att["type"] in NOT_SAVED_ATTACHMENTS:
            return
        if att["type"] in ("instructions", "nested_memory"):
            return "instruction", att
        if att["type"] == "session_context":
            context = att["context"]
            if not isinstance(context, dict) or context.keys() - {"gitStatus", "userEmail"}:
                raise ValueError
            if "gitStatus" in context:
                return "metadata", {"type": "session_context", "gitStatus": context["gitStatus"]}
            return
        if att["type"] == "queued_command":
            return "message", pick(att, "type prompt origin commandMode isMeta runId")
        if att["type"] == "command_permissions":
            return "metadata", pick(att, "type allowedTools")
        if att["type"] == "hook_success" and not row.get("rendered"):
            return "metadata", pick(att, "type hookName hookEvent toolUseID content stdout stderr "
                                        "exitCode command durationMs")
        if row.get("rendered"):
            data = pick(att, "type origin taskId agentId runId")
            if "filename" in att:
                data["filePath"] = att["filename"]
            return "metadata", {**data, "rendered": row["rendered"]}
        raise ValueError
    if typ in ("custom-title", "ai-title", "agent-name", "mode", "permission-mode", "summary",
               "queue-operation", "relocated", "derived-from", "agent-setting"):
        return "metadata", pick(row, "customTitle aiTitle agentName mode permissionMode summary "
                                     "operation content relocatedCwd sessions agentSetting")
    if typ not in NOT_SAVED:
        raise ValueError


def check(value, scope, allowed, tasks):
    """Check Claude-specific references, also inside structured tool outputs."""
    if isinstance(value, dict):
        if value.get("type") in ("thinking", "redacted_thinking", "api-request"):
            return "opaque"
        if value.get("type") in ("image", "document") and "source" in value:
            media(value)
        if not scope.all_work:
            if value.get("kind") == "peer" and not (value.get("senderTaskId") or value.get("fromSession")):
                return "relay"
            origin = value.get("origin")
            if (value.get("commandMode") == "task-notification" or value.get("turnOrigin") == "task-notification"
                    or isinstance(origin, dict) and origin.get("kind") == "task-notification"):
                if "<task-id>" not in str(value) and "runId" not in value and not (
                        isinstance(origin, dict) and origin.get("runId")):
                    return "relay"
        for key, item in value.items():
            name = key.lower().replace("_", "").replace("-", "")
            if name in ("native", "signature", "thinking", "encryptedcontent", "providerdata",
                        "wiretoolinputs", "provideroptions", "providermetadata", "encryptedreasoning",
                        "providerreplay", "rawreasoning", "rawresponse"):
                return "opaque"
            if not scope.all_work:
                if name in ("fromsession", "forkedfromsessionid", "clisessionid") and item not in allowed:
                    return "relay"
                if name in ("agentid", "parentagentid", "childagentid", "sourceagentid",
                            "sendertaskid", "taskid", "runid") and item not in tasks:
                    return "relay"
            if reason := check(item, scope, allowed, tasks):
                return reason
    elif isinstance(value, list):
        for item in value:
            if reason := check(item, scope, allowed, tasks):
                return reason
    elif isinstance(value, str):
        if not scope.all_work:
            ids = re.findall(r"<task-id>([^<]+)</task-id>|\bagentId:\s*([\w-]+)", value)
            if ("<task-notification>" in value and not ids or
                    any((task or agent) not in tasks for task, agent in ids)):
                return "relay"
    elif isinstance(value, float) and not math.isfinite(value):
        return "unreadable"


def screen(data, scope, allowed, directory, tasks):
    try:
        return check(data, scope, allowed, tasks) or hold(data, scope, allowed, directory)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return "unreadable"


def parts(row, detail, orphan, counts):
    """Yield (position, block, event). An unknown block keeps its place."""
    if row["type"] not in ("user", "assistant"):
        yield 0, None, other(row)
        return
    msg = row["message"]
    detail.update(pick(msg, "role model id stop_reason usage"))
    if row.get("isApiErrorMessage") and isinstance(row.get("error"), str):
        detail["error"] = row["error"]
    blocks = msg["content"]
    if isinstance(blocks, str):
        blocks = [blocks]
    if not isinstance(blocks, list) or not blocks:
        raise ValueError
    for ordinal, block in enumerate(blocks):
        if (orphan and row["type"] == "user"
                and not (isinstance(block, dict) and block.get("type") == "tool_result")):
            counts["relay"] += 1
            continue
        try:
            part = content(block, row)
        except (AttributeError, KeyError, TypeError, ValueError):
            counts["unreadable"] += 1
            part = UNREAD
        yield ordinal, block, part


def detached_output(log, payload, counts, used):
    result = payload.get("toolUseResult")
    saved = result.get("persistedOutputPath") if isinstance(result, dict) else None
    preview = payload.get("content")
    if isinstance(preview, str) and preview.startswith("<persisted-output>"):
        match = re.match(r"<persisted-output>\s*Output too large [^\n]*?Full output saved to: ([^\r\n]+)", preview)
        if not match or (saved and match[1] != saved):
            counts["missing_output"] += 1
            return
        saved = match[1]
    if not saved:
        if isinstance(result, dict) and result.get("truncated"):
            counts["truncated"] += 1
        return
    try:
        path = Path(saved)
        if path.parent != log.project / log.owner / "tool-results" or not re.fullmatch(r"[\w-]+\.txt", path.name):
            raise ValueError
        payload["full_output"] = native_bytes(path).decode()
        used.add(path)
    except (OSError, ValueError, TypeError, RuntimeError):
        counts["missing_output"] += 1


def spool(log, scope, counts, used):
    """Tool output Claude moved to a file, when no saved result already holds it."""
    for path in entries(log.project / log.owner / "tool-results", counts):
        mime = {".png": "image/png", ".jpg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp",
                ".pdf": "application/pdf"}.get(path.suffix)
        try:
            raw = native_bytes(path)
            data = base64.b64encode(raw).decode("ascii")
            if path in used or sha256(data.encode()).digest() in used:
                continue
            if mime:
                payload = {"type": "image", "source": {"type": "base64", "media_type": mime, "data": data}}
                payload = stub_media_blocks(payload) if scope.stub_media else payload
                yield Event(log.sid, path.name, -1, "media", -1, {"payload": payload}, "tool-results")
            else:
                text = mask_credentials(raw.decode(errors="replace"))
                yield Event(log.sid, path.name, -1, "artifact", -1, {"name": path.name, "text": text}, "tool-results")
        except (OSError, ValueError, RuntimeError):
            counts["missing_output"] += 1


def event(log, row, detail, block, part, calls, scope, screen, tasks, counts, used):
    """Return (kind, data, reason to hold it) for one block or row."""
    kind, payload = part
    data = {**detail, "payload": payload}
    if kind != "tool_result" and "toolUseResult" in row and not scope.all_work:
        if reason := screen(row["toolUseResult"]):
            return kind, data, reason
    if kind in ("tool_call", "tool_result"):
        call = payload["id" if kind == "tool_call" else "tool_use_id"]
        if not identifier(call):
            raise ValueError
        data["call_id"] = call
        if kind == "tool_call":
            calls.pop(call, None)
            if not isinstance(payload.get("name"), str):
                raise ValueError
        else:
            name = calls.get(call)
            result = payload.get("toolUseResult")
            required = {"Agent": "agentId", "Task": "agentId", "Workflow": "runId"}.get(name)
            if not scope.all_work and (not name or required and not payload.get("is_error")
                                       and not (isinstance(result, dict) and result.get(required))):
                return kind, data, "relay"
            if name:
                payload["name"] = name
            detached_output(log, payload, counts, used)
            if isinstance(payload.get("content"), list):
                used.update(sha256(item["source"]["data"].encode()).digest() for item in payload["content"]
                            if isinstance(item, dict) and item.get("type") == "image")
    if scope.all_work and (new := new_fields(row, block, payload.keys() | set(DETAIL.split()))):
        counts["unknown_field"] += 1
        data["not_understood"] = withhold(new)
    # A hook records a command and output, but isn't an agent invocation.
    hook = kind == "metadata" and payload.get("type") == "hook_success"
    policy = scope.tools if hook or kind in ("tool_call", "tool_result") else scope
    data, masked, reason = screened(data, scope, lambda v: screen(v, policy))
    if masked and not reason:
        data["credential_masked"] = True
        counts["masked_tool" if hook or kind in ("tool_call", "tool_result") else "masked_message"] += 1
    if not reason:
        if kind == "tool_call":
            calls[call] = payload["name"]
        if kind == "tool_result" and isinstance(result, dict) and identifier(result.get("backgroundTaskId")):
            tasks.add(result["backgroundTaskId"])
        if scope.stub_media:
            data = stub_media_blocks(data)
    return kind, data, reason


def conversation(log, parent, scope, allowed, tasks, counts, used):
    calls, occurrences = {}, Counter()
    sid, cwd = log.sid, log.directory
    owners = log.sources | {log.owner}

    def check_row(value, policy=scope):
        return screen(value, policy, allowed, cwd, tasks)

    # The admission pass already charged malformed lines to this scan.
    reread = Counter()
    broken, last = {}, 0
    for number, row in json_rows(log.path, reread, verify=log.blocks, broken=scope.all_work):
        if BROKEN in row:
            broken[number] = row[BROKEN]
            continue
        last = number
        item, slot, detail = f"line:{number}", "", pick(row, DETAIL)
        if identifier(row.get("uuid")):
            item = row["uuid"]
            occurrences[item] += 1
            slot = str(occurrences[item]) if occurrences[item] > 1 else ""
        try:
            location = row.get("cwd", row.get("relocatedCwd", cwd))
            if not scope.all_work and (
                    (location != cwd and not scope.allows(location)) or row.get("sessionId", log.owner) not in owners
                    or row.get("agentId", log.agent) != log.agent):
                counts["changed_during_scan"] += 1
                break
            cwd = location
            if row.get("sessionId") in log.sources:
                detail["sessionId"] = row["sessionId"]
            if not scope.all_work:
                if "uuid" in row and item != row["uuid"]:
                    raise ValueError
                if reason := check_row(row.get("metadata")):
                    counts[reason] += 1
                    continue
            found = list(parts(row, detail, log.agent and not parent and not scope.all_work, counts))
        except BAD_DATA:
            counts["unreadable"] += 1
            found = [(0, row, UNREAD)]
        for ordinal, block, part in found:
            if not part:
                continue
            if part is not UNREAD:
                try:
                    kind, data, reason = event(log, row, detail, block, part, calls, scope, check_row,
                                               tasks, counts, used)
                except BAD_DATA:
                    counts["unreadable"] += 1
                    part = UNREAD
            if part is UNREAD:
                raw = block if isinstance(block, dict) else {"block": block}
                raw, _, reason = screened(withhold(raw), scope, check_row)
                kind, data = "unknown", {**pick(detail, "type timestamp"), "payload": {"type": raw.get("type")},
                                         "not_understood": unread(raw, scope)}
                if not scope.all_work and reason not in ("relay", "location"):
                    reason = None  # Only the names are saved.
            if reason:
                counts[reason] += 1
                if not scope.all_work:
                    continue
                kind, data = "unknown", {**pick(detail, "type timestamp"), "not_understood": {"withheld": reason}}
            yield Event(sid, item, ordinal, kind, number, data, slot)
    for number, data in damaged(broken, last):
        yield Event(sid, f"line:{number}", 0, "unknown", number, data)
    for key in ("changed_during_scan", "unreadable_stream", "unsafe_file"):
        if reread[key]:
            counts[key] += reread[key]


def read(path: Path, scope: Scope, counts: Counter, prior: set[str]) -> Iterator[Event]:
    pointers = None
    if path.name == "claude-code-sessions":
        pointers = desktop(path, scope, counts)
        path = projects_root(path)
    if not path.is_dir() or linked(path):
        counts["missing_projects"] += 1
    logs, journals, ambiguous, occurrences = inventory(path, pointers, scope, counts)
    if missing := prior - logs.keys():
        counts["previously_saved_now_unavailable"] = len(missing)
    allowed = set(logs)
    aliases = {p["sessionId"]: sid for sid, p in (pointers or {}).items() if sid in logs and p}
    allowed.update(aliases)
    projects = defaultdict(list)
    agents = {}
    tasks = defaultdict(set)
    for sid, log in logs.items():
        projects[log.project].append(log)
        if log.agent:
            agents[log.owner, log.run, log.agent] = sid
            if occurrences[log.owner, log.agent] == 1:
                tasks[log.owner].add(log.agent)

    for journal in journals:
        owner, run = journal.owner, journal.run
        if not scope.all_work and (
                owner not in logs or logs[owner].project != journal.project or not identifier(run)):
            counts["relay"] += 1
            continue
        directory = logs[owner].directory if owner in logs else None
        problems, workers = Counter(), set()
        for number, row in json_rows(journal.path, problems):
            data = pick(row, "type key phase label agentId sessionId result error toolsUsed")
            data["workflow"] = run
            if row.get("type") in ("started", "result", "failed"):
                worker = agents.get((owner, run, str(row.get("agentId"))))
                if not worker and not scope.all_work:
                    problems["relay"] += 1
                    continue
                workers.add(worker)
                data["worker_id"] = worker
            elif row != {"type": "launched"}:
                problems["unreadable"] += 1
                if not scope.all_work:
                    continue
                data["not_understood"] = withhold({k: v for k, v in row.items() if k not in data})
            data, _, reason = screened(data, scope, lambda v: screen(
                v, scope, allowed, directory, tasks[owner] | {str(row.get("agentId"))}))
            if reason:
                problems[reason] += 1
                continue
            kind = "error" if row.get("type") == "failed" else "workflow"
            yield Event(owner, f"workflow:{run}:{number}", 0, kind, number, data)
        counts.update(problems)
        if not scope.all_work and (problems or not workers):
            continue
        # Workflow summaries mix worker results. Require the matching journal
        # and every contributing transcript before admitting the aggregate.
        folder = journal.path.parents[3] / "workflows"
        summary = folder / (run + ".json")
        if linked(folder):
            counts["unsafe_file"] += 1
            continue
        if summary.is_file():
            row = sidecar(summary, counts)
            if row.get("runId") != run or row.get("agentCount") != len(workers):
                counts["unresolved_workflow"] += 1
                if not scope.all_work:
                    continue
            data = pick(row, "runId agentCount workflowName script status summary result error taskId "
                             "startTime durationMs phases logs")
            task_ids = {run}
            if identifier(row.get("taskId")):
                task_ids.add(row["taskId"])
            data, _, reason = screened(data, scope, lambda v: screen(
                v, scope, allowed, directory, tasks[owner] | task_ids))
            if reason:
                counts[reason] += 1
                continue
            tasks[owner].update(task_ids)
            yield Event(owner, f"workflow:{run}", 0, "workflow", number + 1, data)
        tasks[owner].add(run)

    for project, group in projects.items():
        used = set()
        worktree = yield from project_record(project, group, project in ambiguous, scope, allowed, counts)
        for log in group:
            sid, owner = log.sid, log.owner
            info = {"directory": log.directory}
            if worktree:
                info["project_id"] = worktree
            parent = None
            if log.agent:
                info["agentId"] = log.agent
                if log.run:
                    info["workflow"] = log.run
                if "parentAgentId" in log.meta:
                    parent = agents.get((owner, log.run, str(log.meta["parentAgentId"])))
                elif owner in logs:
                    parent = owner
                if parent:
                    info.update(pick(log.meta, "agentType description model toolUseId spawnDepth workflowPhase"))
                else:
                    counts["relay"] += 1
            elif pointers:
                pointer = pointers[sid]
                if reason := screen(pointer, scope, allowed, log.directory, tasks[owner]):
                    counts[reason] += 1
                else:
                    info["desktop"] = pointer
                    spawn = pointer.get("spawnedFrom")
                    if isinstance(spawn, dict):
                        parent = aliases.get(spawn.get("sessionId"))
            if parent:
                info["parent_id"] = parent
            if log.sources:
                info["source_sessions"] = sorted(log.sources)
            info, _, reason = screened(info, scope, lambda v: screen(
                v, scope, allowed, log.directory, tasks[owner] | {log.agent}))
            if reason:
                counts[reason] += 1
                continue
            counts["sessions"] += 1
            yield Event(sid, "", -1, "session", -1, info)
            yield from conversation(log, parent, scope, allowed, tasks[owner].copy(), counts, used)
        if scope.all_work:  # Workers share the folder of the session that started them.
            for log in {log.owner: log for log in reversed(group)}.values():
                yield from spool(log, scope, counts, used)
