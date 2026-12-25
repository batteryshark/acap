"""Decode a screened OpenCode V2 row. Identity and ordering live in the reader."""
import re


class NewFields(ValueError):
    """A record we can read, with fields we don't know: (object, names)."""


def _check(obj, optional=(), **required):
    if not isinstance(obj, dict) or any(
        not isinstance(obj.get(key), cls) for key, cls in required.items()
    ):
        raise ValueError("malformed OpenCode record")
    if new := obj.keys() - required.keys() - set(optional):
        raise NewFields(obj, new)


def _time(value, *optional):
    _check(value, optional, created=(int, float))
    if any(type(t) not in (int, float) for t in value.values()):
        raise ValueError("malformed OpenCode time")


def _error(error):
    # The provider's raw HTTP response isn't part of the visible failure.
    _check(error, ("status", "retryAfterMs", "response"), type=str, message=str)
    return {k: v for k, v in error.items() if k != "response"}


def _text(part):
    _check(part, ("native", "time"), type=str, text=str)
    if part["type"] not in ("text", "reasoning"):
        raise ValueError("unsupported assistant content")
    if "time" in part:
        _time(part["time"], "completed")
    result = part.copy()
    # native contains provider replay, including reasoningEncryptedContent.
    native = result.pop("native", {})
    if not isinstance(native, dict):
        raise ValueError("malformed provider metadata")
    if native.get("phase") in ("commentary", "final_answer"):
        result["phase"] = native["phase"]
    return result


def _message(kind, data):
    _time(data.get("time"), "firstToken", "streamed", "completed")
    if "model" in data:
        _check(data["model"], ("variant",), id=str, providerID=str)
    message = {"type": kind, **data}
    common = ("time", "metadata")
    match kind:
        case "user":
            _check(data, (*common, "files", "agents", "skills"), text=str)
            files = data.get("files", [])
            if not isinstance(files, list):
                raise ValueError("malformed attachments")
            for file in files:
                if "uri" in file:
                    _check(file, ("name", "description", "mention"), uri=str, mime=str, source=dict)
                    if not re.fullmatch("media:[0-9a-f]{64}", file["uri"]):
                        raise ValueError("unsupported attachment reference")
                else:
                    _check(file, ("name", "description", "mention"), data=str, mime=str, source=dict)
                match file["source"]:
                    case {"type": "inline"} | {"type": "uri", "uri": str()}:
                        pass
                    case _:
                        raise ValueError("unsupported attachment source")
        case "synthetic" | "system":
            _check(data, (*common, "description"), text=str)
        case "assistant":
            _check(data, (*common, "finish", "rawFinish", "native", "tokens", "cost",
                          "snapshot", "error", "retry", "credentialID"), agent=str, model=dict, content=list)
            message.pop("native", None)
            message.pop("credentialID", None)
            # Normal turns store [] here and use session_part. Imports can inline text.
            message["content"] = [_text(part) for part in data["content"]]
            if "retry" in data:
                retry = data["retry"]
                _check(retry, attempt=int, at=(int, float), error=dict)
                message["retry"] = {**retry, "error": _error(retry["error"])}
            if "error" in data:
                message["error"] = _error(data["error"])
                return "error", message
        case "compaction":
            extras = (*common, "cost", "tokens", "model", "native", "credentialID")
            if data.get("status") == "failed":
                _check(data, extras, reason=str, status=str, error=dict)
                message["error"] = _error(data["error"])
            elif data.get("status") in ("running", "completed"):
                _check(data, extras, reason=str, status=str, summary=str)
            else:
                raise ValueError("unsupported compaction state")
            message.pop("native", None)
            message.pop("credentialID", None)
            return "compaction", message
        case "idle":
            _check(data, (*common, "error"), outcome=str)
            if data["outcome"] not in ("succeeded", "failed", "interrupted"):
                raise ValueError("unsupported turn outcome")
            if "error" in data:
                message["error"] = _error(data["error"])
            if "error" in data or data["outcome"] == "failed":
                return "error", message
            return "metadata", message
        case "model-switched":
            _check(data, (*common, "previous"), model=dict)
            return "metadata", message
        case "agent-switched":
            _check(data, (*common, "previous"), agent=str)
            return "metadata", message
        case "location-switched":
            _check(data, (*common, "previous", "projectID", "subpath"), location=dict)
            _check(data["location"], directory=str)
            return "metadata", message
        case _:
            raise ValueError("unsupported OpenCode message")
    return "message", message


def _tool(data):
    _check(data, ("executed", "native"), type=str, id=str, name=str, time=dict, state=dict)
    if not data["id"] or not data["name"]:
        raise ValueError("missing tool identity")
    state = data["state"]
    if not isinstance(state.get("metadata", {}), dict):
        raise ValueError("malformed tool metadata")
    match state.get("status"):
        case "streaming":
            _check(state, status=str, input=str)
        case "running":
            _check(state, ("data",), status=str, input=dict, metadata=dict)
        case "completed":
            _check(state, ("metadata",), status=str, input=dict, content=list)
        case "error":
            _check(state, ("metadata", "content"), status=str, input=dict, error=dict)
            state = {**state, "error": _error(state["error"])}
        case _:
            raise ValueError("unsupported tool state")
    if "content" in state:
        if not isinstance(state["content"], list) or not state["content"]:
            raise ValueError("malformed tool output")
        for item in state["content"]:
            match item:
                case {"type": "text"}:
                    _check(item, type=str, text=str)
                case {"type": "file"}:
                    _check(item, ("name",), type=str, uri=str, mime=str)
                case _:
                    raise ValueError("unsupported tool output")

    _time(data["time"], "ran", "completed")
    time, state = data["time"].copy(), state.copy()
    identity = {"type": "tool", "id": data["id"], "name": data["name"]}
    call = {**identity, "input": state.pop("input")}
    if "executed" in data:
        if not isinstance(data["executed"], bool):
            raise ValueError("malformed tool execution flag")
        call["executed"] = data["executed"]
    if state["status"] == "streaming":
        yield "tool_call", {**call, **state, "time": time}
        return
    # Progress and completion belong to the result, never to the original input.
    yield "tool_call", {**call, "time": {"created": time.pop("created")}}
    yield "tool_result", {**identity, **state, "time": time}


def decode(table: str, kind: str, data: dict):
    """Yield common events, or raise ValueError before yielding any of a bad row."""
    if not isinstance(data, dict) or not isinstance(data.get("metadata", {}), dict):
        raise ValueError("malformed OpenCode row")
    if table == "session_message":
        yield _message(kind, data)
    elif table == "session_part" and data.get("type") == kind:
        if kind == "tool":
            yield from _tool(data)
        elif kind in ("text", "reasoning"):
            yield "thinking" if kind == "reasoning" else "message", _text(data)
        else:
            raise ValueError("unsupported OpenCode part")
    else:
        raise ValueError("unexpected OpenCode row type")


def read(table, kind, data):
    """Return the events and the fields this version doesn't know. Those never cost the record."""
    unknown = {}
    while True:
        try:
            return list(decode(table, kind, data)), unknown
        except NewFields as exc:
            obj, names = exc.args
            for name in sorted(names):
                unknown[f"{name}#{len(unknown)}" if name in unknown else name] = obj.pop(name)
