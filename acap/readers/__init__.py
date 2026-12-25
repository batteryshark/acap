"""Map configured sources to the harnesses that recorded them."""
import re

from . import antigravity, claude, codex, opencode


BY_SOURCE = {
    "opencode": opencode.read,
    "claude-cli": claude.read,
    "claude-desktop": claude.read,
    "codex-cli": codex.read,
    "codex-desktop": codex.read,
    "antigravity-cli": antigravity.read,
    "antigravity-desktop": antigravity.read,
}


def store_path(name, path):
    """Claude Desktop pointers can select transcripts from the CLI store."""
    if name.startswith("claude-"):
        return claude.projects_root(path).resolve()
    return path


def read(name, path, scope, counts, prior):
    # Check on iteration so even a missing store gets an unfinished scan receipt.
    if not (path.is_file() if name == "opencode" else path.is_dir()):
        raise FileNotFoundError
    for event in BY_SOURCE[name](path, scope, counts, prior):
        if scope.all_work and "not_understood" in event.data:
            counts[remark(event)] += 1
        yield event


def plain(names):
    """Field names are format, but a dictionary's keys can be content."""
    return ", ".join(sorted({n if re.fullmatch(r"[\w.#-]{1,40}", str(n)) else "?" for n in map(str, names)})[:5])


def remark(event):
    """What this version didn't understand, for acap check. It counts per capture, so it ends when its cause does."""
    data, names = event.data, event.data["not_understood"]
    payload = data.get("payload")
    native = payload.get("type") if isinstance(payload, dict) else None
    what = plain([native or data.get("type") or data.get("step_type") or event.kind])
    if isinstance(names, dict) and names.keys() == {"withheld"}:
        return f"withheld: {what} saved without content; it holds a secret that can't be masked"
    if event.kind == "unknown":
        return f"new: {what} saved as found; this version can't read them yet"
    return f"new: {what} saved with the new field {plain(names)}"
