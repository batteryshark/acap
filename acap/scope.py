"""Work locations and recognizable cross-session references."""
import base64
from copy import copy
import json
import math
import os
from pathlib import Path
import re
import shlex
import stat
import sys
import unicodedata
from urllib.parse import unquote, urlsplit


_MAC_DENIED = {"_planner", "icloud drive", "iclouddrive", "mobile documents",
               "com~apple~clouddocs"}
_PATH_END = r"""(?=$|[/\s'"`):,;])"""


def _mac_fold(value):
    # Widen denials only. A case-sensitive volume can have two distinct roots.
    return unicodedata.normalize("NFKC", value).casefold()


def _deny_pattern(prefix, carved=(), *, ignore_case=False):
    flags = re.I if ignore_case else 0
    if not carved:
        return re.compile(re.escape(prefix) + _PATH_END, flags)
    sep = "" if prefix.endswith("/") else "/"
    tails = "|".join(re.escape(rel) + _PATH_END for rel in sorted(carved))
    return re.compile(re.escape(prefix) + rf"(?!{re.escape(sep)}(?:{tails}))" + _PATH_END, flags)


def _has_no_symlinks(path):
    # Resolving only the final target misses links passing through a denied
    # tree and back out. A missing historical suffix is still admissible.
    prefix = Path(path.anchor)
    try:
        for name in path.parts[1:]:
            prefix /= name
            info = prefix.lstat()
            if stat.S_ISLNK(info.st_mode) or (os.name == "nt" and
                                              info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                return False
    except FileNotFoundError:
        return True
    except (OSError, ValueError):
        return False
    return True


class Scope:
    def __init__(self, roots, exclude, *, all_work=False, external_tools=False, stub_media=False,
                 inherited_exclude=()):
        if type(all_work) is not bool or (all_work and sys.platform != "linux"):
            raise ValueError("all_work must be a boolean and can only be enabled on Linux")
        if type(external_tools) is not bool or (external_tools and sys.platform != "darwin"):
            raise ValueError("external_tools must be a boolean and is only available on macOS")
        if type(stub_media) is not bool:
            raise ValueError("stub_media must be a boolean")
        self.all_work = all_work
        self.stub_media = stub_media
        if all_work:
            if roots is not None or exclude or inherited_exclude:
                raise ValueError("choose all_work or roots/exclude, not both")
            roots = ()
        elif roots is None:
            if not exclude:
                raise ValueError("set roots or provide a nonempty exclude list")
            roots = ()  # Exclusion-only capture still applies platform and location checks.
        elif not roots:
            raise ValueError("roots cannot be empty; omit it to use exclude alone")
        self.mac_home = Path.home() if sys.platform == "darwin" else None
        self.mac_library = Path(_mac_fold(str(self.mac_home / "Library"))) if self.mac_home else None
        self.roots = set()
        self.excluded = set()
        for paths, target in ((roots, self.roots), (exclude, self.excluded)):
            for path in paths:
                if not path.is_absolute() or ".." in path.parts:
                    raise ValueError("use absolute work directories without '..'")
                target.add(path)
                if not self.mac_home or target is self.excluded:
                    target.add(path.resolve())
        if self.mac_home:
            self.excluded = {Path(_mac_fold(str(p))) for p in self.excluded}
        inherited = set()
        for path in inherited_exclude:
            if not path.is_absolute() or ".." in path.parts:
                raise ValueError("use absolute work directories without '..'")
            inherited.add(path)
            inherited.add(path.resolve())
        if self.mac_home:
            inherited = {Path(_mac_fold(str(p))) for p in inherited}
        root_pairs = [(Path(_mac_fold(str(r))), r) if self.mac_home else (r, r) for r in self.roots]
        self.ancestor_excluded = []
        for path in inherited:
            if path in self.excluded:
                continue
            carved = [(rcmp, rorig) for rcmp, rorig in root_pairs if rcmp.is_relative_to(path)]
            if not carved:
                self.excluded.add(path)
            elif not any(rcmp == path for rcmp, _ in carved):
                self.ancestor_excluded.append((
                    path,
                    tuple(rorig for _, rorig in carved),
                    tuple(rcmp.relative_to(path).as_posix() for rcmp, _ in carved),
                ))
        self.denied_text = []
        if self.mac_home:
            home = Path(_mac_fold(str(self.mac_home)))
            for p in self.excluded:
                if p.is_relative_to(home):
                    alias = Path("~") / p.relative_to(home)
                    self.denied_text.append(_deny_pattern(str(alias)))
            for p, _, rels in self.ancestor_excluded:
                if p.is_relative_to(home):
                    alias = Path("~") / p.relative_to(home)
                    self.denied_text.append(_deny_pattern(str(alias), rels))
            folders = "|".join(map(re.escape, sorted(_MAC_DENIED)))
            self.denied_text.append(re.compile(rf"""(?:^|[/\s'"`=:])(?:{folders})""" + _PATH_END))
        if os.name == "nt":
            self.denied_text.extend(_deny_pattern(p.as_posix(), ignore_case=True) for p in self.excluded)
            self.denied_text.extend(_deny_pattern(p.as_posix(), rels, ignore_case=True)
                                    for p, _, rels in self.ancestor_excluded)
        else:
            self.denied_text.extend(_deny_pattern(str(p)) for p in self.excluded)
            self.denied_text.extend(_deny_pattern(str(p), rels) for p, _, rels in self.ancestor_excluded)

        # Only pass this view to recorded tool payloads after admission.
        # Keep named exclusions, alias checks and the same relay checks.
        self.tools = self
        self._operand = False
        if external_tools:
            self.tools = copy(self)
            self.tools._operand = True

    def allows(self, location):
        if not isinstance(location, str) or not location or "\0" in location:
            return False
        if os.name == "nt":
            location = location.removeprefix("\\\\?\\")
        path = Path(location)
        if not path.is_absolute() or ".." in path.parts:
            return False
        if self.all_work:
            return True
        if os.name == "nt":
            if len(path.drive) != 2 or any(":" in p or p.endswith((" ", ".")) for p in path.parts[1:]):
                return False
            if not _has_no_symlinks(path):
                return False
        if self.mac_home:
            if not self._operand and self.roots and not any(path.is_relative_to(p) for p in self.roots):
                return False
            folded = Path(_mac_fold(str(path)))
            if not self._operand and self.mac_library and folded.is_relative_to(self.mac_library):
                return False
            if _MAC_DENIED.intersection(folded.parts):
                return False
            if any(folded.is_relative_to(p) for p in self.excluded):
                return False
            if any(folded.is_relative_to(p) and not any(path.is_relative_to(r) for r in carved)
                   for p, carved, _ in self.ancestor_excluded):
                return False
            return _has_no_symlinks(path)
        try:
            canonical = path.resolve()
        except (OSError, RuntimeError):
            return False
        for observed in (path, canonical):
            if any(observed.is_relative_to(p) for p in self.excluded):
                return False
            if any(observed.is_relative_to(p) and not any(observed.is_relative_to(r) for r in carved)
                   for p, carved, _ in self.ancestor_excluded):
                return False
            if self.roots and not any(observed.is_relative_to(p) for p in self.roots):
                return False
        return True


SESSION_ID = re.compile(r"\bses_[A-Za-z0-9_-]+")
# Match real credential literals and key prefixes without mangling ordinary code
# (e.g., `char *token = strtok(...)`, `token: str`, `password = os.getenv(...)`).
_NON_SECRET_VALUE = (
    r"(?:None|null|true|false|int|str|float|bool|dict|list|bytes|any|object|string|number|boolean|"
    r"required|optional|missing|empty|invalid|expired|masked|redacted|"
    r"os\.(?:getenv|environ)|process\.env|env\.|getenv|strtok|split|strip|read|load|get_|"
    r"\[credential masked\]|<redacted>|\$\{|\"\"|''|``)"
)
SECRET = re.compile(
    r"-----BEGIN [ A-Z]*PRIVATE KEY-----|"
    r"\bbearer\s+(?![{\[<$])[a-zA-Z0-9_.+/=-]{8,}|://[^/\s:@]+:[^/\s@]+@|"
    r"\b(?:sk-[a-zA-Z0-9_-]{16,}|gh[pousr]_\w{20,}|github_pat_\w{20,}|(?-i:AKIA[0-9A-Z]{16}|AIza[\w-]{35})|"
    r"xox[abprs]-[\w-]{10,}|ya29\.[\w-]{20,}|eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{5,})|"
    r"""(?:"[\w-]{0,64}(?:api[_-]?key|password|passwd|secret[_-]?access[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|session[_-]?token|secret)"\s*:\s*"(?!""" + _NON_SECRET_VALUE + r""")[^"\r\n]{4,}")|"""
    r"""(?:\b[\w-]{0,64}(?:api[_-]?key|password|passwd|secret[_-]?access[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|session[_-]?token|secret)\b['"]?\s*[:=]\s*(?!""" + _NON_SECRET_VALUE + r"""\b)(?:"[^"\r\n]{4,}"|'[^'\r\n]{4,}'|(?![a-zA-Z_][\w.]*\s*\()[^\s,;'"`()\[\]{}]{4,}))""",
    re.IGNORECASE,
)
SECRET_FIELDS = {"authorization", "apikey", "password", "passwd", "accesstoken", "refreshtoken",
                 "secret", "token", "cookie", "privatekey", "awssecretaccesskey", "clientsecret"}


def attached_text(value):
    """The text of an inline user file. OpenCode puts its bytes in a base64 field. None for anything else."""
    if (isinstance(value.get("mime"), str) and value["mime"].startswith(("text/", "application/json"))
            and "data" in value and isinstance(value.get("source"), dict)):
        raw = base64.b64decode(value["data"], validate=True)
        try:
            return raw.decode()
        except UnicodeDecodeError:
            return raw.decode("latin-1")
    return None


def mask_credentials(value):
    """Mask credential literals and secret dict fields without wiping unrelated code.

    Looks wherever hold() looks, or a secret it found would stay in the saved copy.
    """
    if isinstance(value, str):
        if "PRIVATE KEY-----" in value.upper():
            return "[private key material withheld]"
        if value.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(value)
            except ValueError:
                parsed = None
            # Names like "token" are only recognized as JSON fields.
            if (masked := mask_credentials(parsed)) != parsed:
                value = json.dumps(masked, ensure_ascii=False)
        return SECRET.sub("[credential masked]", value)
    if isinstance(value, dict):
        result = {}
        for key, field in value.items():
            name = key.lower().replace("_", "").replace("-", "")
            result[SECRET.sub("[credential masked]", key)] = (
                None if name in SECRET_FIELDS and field else mask_credentials(field))
        try:
            text = attached_text(value)
        except (ValueError, TypeError):
            text = None
        if text is not None and (masked := mask_credentials(text)) != text:
            result["data"] = base64.b64encode(masked.encode()).decode("ascii")
        return result
    if isinstance(value, list):
        return [mask_credentials(field) for field in value]
    return value


# Encrypted or raw reasoning and the provider's own replay data. Unreadable, or not part of the visible work.
OPAQUE = {"reasoningencryptedcontent", "encryptedsignature", "thinkingsignature", "encryptedcontent",
          "rawreasoning", "providerreplay", "thoughtsignature", "encryptedreasoning", "rawresponse"}
# The same under names that are ordinary words elsewhere, such as in a tool's input.
_PROVIDER = OPAQUE | {"native", "signature", "rawcontent", "replacementhistory", "wiretoolinputs", "credentialid",
                      "providerdata", "providermetadata", "provideroptions", "providerstate"}
_HIDDEN_TYPES = {"redacted_thinking", "encrypted_reasoning", "raw_reasoning", "reasoning_text"}
_ENCODED = re.compile(r"(?!iVBOR|/9j/|R0lGOD|UklGR|JVBER)[A-Za-z0-9+/_-]{200,}={0,2}")  # Not an image or PDF.


def withhold(value):
    """Take provider data out of a value nobody has decoded, and leave the rest."""
    if isinstance(value, dict):
        if value.get("type") in _HIDDEN_TYPES:
            return {"type": value["type"], "withheld": True}
        return {k: "[opaque data withheld]" if field and k.lower().replace("_", "").replace("-", "") in _PROVIDER
                else withhold(field) for k, field in value.items()}
    if isinstance(value, list):
        return [withhold(field) for field in value]
    if isinstance(value, bytes):
        return f"[{len(value)} bytes]"
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, str) and _ENCODED.fullmatch(value):
        return f"[opaque data withheld, {len(value)} characters]"
    return value


def damaged(broken, last):
    """Turn a transcript's lines that aren't JSON into records. last is the number of its last good line.

    A crash in mid-write breaks a single line: nothing to learn there. If
    several follow the last good line, the harness has changed its format.
    """
    changed = [number for number in broken if number > last]
    if last and len(changed) == 1:
        changed = []
    for number, text in broken.items():
        text = mask_credentials(_ENCODED.sub("[opaque data withheld]", text))
        if number in changed:
            yield number, {"payload": {"type": "broken-line"}, "not_understood": {"line": text}}
        else:
            yield number, {"payload": {"type": "broken-line", "text": text}}


def screened(value, scope, screen):
    """Return (value, masked, reason to hold it).

    A scoped machine holds the whole record. In all-work mode losing work costs
    more (D20): take out what the screen objects to and keep the rest.
    """
    found = set()
    while reason := screen(value):
        if not scope.all_work or reason in found:
            break
        found.add(reason)
        value = mask_credentials(value) if reason == "credential" else withhold(value)
    masked = "credential" in found
    if scope.all_work and reason and reason != "credential":
        # The screen stops at the first thing it finds. A credential can be behind it.
        clean = mask_credentials(value)
        masked = masked or clean != value
        value, reason = clean, "credential" if mask_credentials(clean) != clean else None
    return value, masked, reason


def unread(fields, scope):
    """What a reader met and doesn't know. Nobody can say what it means, so a scoped machine keeps only the names."""
    if scope.all_work:
        return withhold(fields)
    return sorted(k if re.fullmatch(r"\w{1,40}", k) else "?" for k in fields)


SESSION_FIELDS = {"sessionid", "childid", "parentsessionid", "childsessionid",
                  "sourcesessionid", "forksessionid"}
PATH_FIELDS = {"cwd", "workdir", "directory", "workingdirectory", "path", "filepath",
               "absolutepath", "targetfile", "searchpath", "directorypath"}


def local_path(value):
    if not value.startswith("file:"):
        return Path(value)
    uri = urlsplit(value)
    if uri.netloc or not uri.path.startswith("/") or uri.query or uri.fragment:
        raise ValueError("not a local file")
    path = unquote(uri.path, errors="strict")
    if os.name == "nt":
        if not re.match(r"^/[A-Za-z]:/", path):
            raise ValueError("expected a local drive URI")
        path = path[1:]
    return Path(path)


def allowed_path(value, scope, directory):
    if not isinstance(value, str):
        return False
    try:
        # Expand only the SQLite URI prefix seen in recorded shell inputs.
        if scope._operand and value.startswith("file:$HOME/") and value.endswith("?mode=ro"):
            value = "file:" + str(Path.home()) + value[len("file:$HOME"):-len("?mode=ro")]
        if scope._operand and value == "~":
            value = str(Path.home())
        path = local_path(value)
        if value.startswith("~"):
            if not value.startswith(("~/", "~" + os.sep)):
                return False
            path = Path.home() / value[2:]
        if directory:
            path = Path(directory) / path
        return scope.allows(str(path))
    except (ValueError, RuntimeError):
        return False


# shlex turns path.split('/') into a standalone "/" operand. Only treat
# separators as syntax inside a single, quoted Python stdin script. Leave
# actual paths, including open('/'), and all other commands to normal checks.
_PYTHON_STDIN = re.compile(
    r"""python3? (?:-[BSI]+ )*- <<(['"])(\w+)\1\n"""
)
_SEPARATOR = re.compile(
    r"""\.(?:r?split|r?partition|[lr]?strip|startswith|endswith)\(\s*(['"])/\1(?=\s*[,)])"""
)


def command_paths(command):
    """Recognize literal path operands without evaluating shell syntax."""
    if isinstance(command, str):
        if os.name == "nt":
            command = command.replace("\\", "/")
        elif match := _PYTHON_STDIN.match(command):
            lines = command[match.end():].split("\n")
            if lines[-1] == "":
                lines.pop()
            marker = match[2]
            if lines and lines[-1] == marker and marker not in lines[:-1]:
                command = _SEPARATOR.sub(lambda m: m[0].replace("/", "_"), command)
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        words = lexer
    elif isinstance(command, list):
        words = command
    else:
        return
    previous = ""
    for word in words:
        if not isinstance(word, str):
            continue
        # A URI query (e.g. ?mode=ro) is not an option assignment.
        arg = word.partition("=")[2] if "=" in word and not word.startswith("file:") else word
        if arg and "://" not in arg and ("/" in arg or os.sep in arg or previous in ("cd", "pushd")):
            yield arg, previous in ("cd", "pushd")
        elif arg.startswith("file:"):
            yield arg, False
        previous = word


def hold(value, scope, allowed, directory=None):
    """Return a coarse reason, never a value from a rejected record."""
    if isinstance(value, dict):
        # A text attachment must pass the same checks as the prompt itself.
        try:
            text = attached_text(value)
        except (ValueError, TypeError):
            return "unreadable"
        if reason := hold(text, scope, allowed, directory):
            return reason
        base = directory
        if not scope.all_work:
            for key, field in value.items():
                if (isinstance(key, str) and isinstance(field, str) and field
                        and key.lower().replace("_", "").replace("-", "") in {"cwd", "workdir", "workingdirectory"}):
                    base = os.path.join(directory or "", os.path.expanduser(field))
                    break
        for key, field in value.items():
            name = key.lower().replace("_", "").replace("-", "")
            if name in SECRET_FIELDS and field:
                return "credential"
            if not scope.all_work and name in SESSION_FIELDS and (not isinstance(field, str) or field not in allowed):
                return "relay"
            if name in OPAQUE:
                return "opaque"
            if not scope.all_work and name in PATH_FIELDS and field not in (None, "") and not allowed_path(field, scope, directory):
                return "location"
            if not scope.all_work and name in {"cmd", "command", "commandline"}:
                try:
                    bases = [base]
                    for path, moves in command_paths(field):
                        if any(not allowed_path(path, scope, b) for b in bases):
                            return "location"
                        if moves:
                            bases.append(os.path.join(bases[-1] or "", os.path.expanduser(path)))
                except ValueError:
                    return "location"
            reason = hold(key, scope, allowed) or hold(field, scope, allowed, directory)
            if reason:
                return reason
    elif isinstance(value, list):
        for field in value:
            reason = hold(field, scope, allowed, directory)
            if reason:
                return reason
    elif isinstance(value, str):
        if SECRET.search(value):
            return "credential"
        if not scope.all_work and any(ref not in allowed for ref in SESSION_ID.findall(value)):
            return "relay"
        if scope.mac_home:
            value = _mac_fold(value)
        if os.name == "nt":
            value = value.replace("\\", "/")
        if any(pattern.search(value) for pattern in scope.denied_text):
            return "location"
    return None
