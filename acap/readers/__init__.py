"""Map configured sources to the harnesses that recorded them."""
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
    yield from BY_SOURCE[name](path, scope, counts, prior)
