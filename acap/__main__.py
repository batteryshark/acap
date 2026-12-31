"""Capture local agent histories in a private SQLite archive."""
import argparse
from collections import Counter
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import time
import tomllib

from . import __version__, archive, check, readers
from .scope import Scope, _mac_fold


_TARGET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}")


def command_line():
    parser = argparse.ArgumentParser(
        prog="acap", description=__doc__, allow_abbrev=False,
        epilog="Example: acap --config work.toml capture",
    )
    parser.add_argument("--version", action="version", version=f"acap {__version__}")
    parser.add_argument("--config", type=Path, default=Path.home() / ".config/acap/config.toml",
                        help="settings file (default: ~/.config/acap/config.toml)")
    commands = parser.add_subparsers(dest="action", required=True)
    cap = commands.add_parser(
        "capture", help="save new and revised records once",
        description="Save eligible sessions from the configured stores. Exit 3 means the scan "
                    "finished with gaps; check counts in the JSON receipt. With all_work = true a "
                    "finished scan exits 0. Run acap check after it.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Example work.toml:
  archive = "~/.local/share/acap"
  roots = ["~/Projects/widget"]
  exclude = ["~/Projects/widget/private"]

  [isolated.experiment]
  archive = "~/.local/share/acap-isolated/experiment"
  roots = ["~/_untracked/experiment"]

  [sources]
  claude-cli = "~/.claude/projects"

The first capture writes history. Exclusions do not erase previous saves.
Both lists include subdirectories. Omit roots and set a nonempty exclude
list to capture all other eligible locations in the configured stores.
[isolated.NAME] routes its roots into a separate local-only archive and
automatically excludes them from the main archive.
On a dedicated Linux account, all_work = true replaces roots, exclude and
isolated, and also admits cross-project tool paths and session references.
On macOS external_tools = true allows recorded tool paths outside the roots.
claude-cli includes Desktop sessions in the same store.

Available sources:
  """ + "\n  ".join(readers.BY_SOURCE) + "\n\nExample: acap --config work.toml capture")
    cap.add_argument("--isolated", metavar="NAME",
                     help="capture only one configured [isolated.NAME] target")
    run = commands.add_parser("run", help="capture now and daily in the foreground",
                              epilog="Example: acap run --every-hours 12", allow_abbrev=False)
    run.add_argument("--every-hours", type=int, default=24, metavar="N",
                     help="hours between captures (default: 24)")
    run.add_argument("--isolated", metavar="NAME",
                     help="capture only one configured [isolated.NAME] target")
    st = commands.add_parser("status", help="show the last scan and coverage counts per source",
                             epilog="Example: acap status")
    st.add_argument("--isolated", metavar="NAME",
                    help="show status for one configured [isolated.NAME] target")
    compare = commands.add_parser(
        "check", help="compare the archive with what each source holds",
        description="Count the records in each source and look for them in the archive. Prints one line per "
                    "problem and exits 3, or prints nothing and exits 0. Needs all_work = true: under "
                    "roots or exclude, records are missing on purpose. Lines starting with 'note' are not "
                    "problems: that content is saved, but this version doesn't know its format yet.",
        epilog="Example: acap check --known")
    compare.add_argument("--known", action="store_true", help="also list what is left out on purpose, and why")
    snap = commands.add_parser("snapshot", help="save a verified, standalone SQLite copy",
                               epilog="Example: acap snapshot ~/backups/acap-today")
    snap.add_argument("--isolated", metavar="NAME",
                      help="snapshot one configured [isolated.NAME] target")
    snap.add_argument("directory", type=Path, help="fresh private destination")
    commands.add_parser(
        "sync", help="copy saved changes to the receiver (one way)",
        description="Run capture first. Sync copies saved changes to the receiver over Tailscale. "
                    "It doesn't scan local history or pull remote changes. Run it again to resume. "
                    "commits_sent=0 means the receiver is current.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Add to the capture config (use the receiver's Tailscale IPv4 for remote delivery):
  [sync]
  host = "127.0.0.1"
  port = 8767
  token_file = "~/.config/acap/keys/mac"

Use the same private token as the desktop (see acap receive --help).
Example: acap --config work.toml sync""")
    commands.add_parser(
        "receive", help="accept archives from configured peers in the foreground",
        description="Listen on the desktop's Tailscale IPv4. Give each sender a stable name, "
                    "its own Tailscale IPv4 and a distinct shared token. For a local trial "
                    "use 127.0.0.1 on both sides.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Example desktop.toml for a local trial:
  [receive]
  directory = "~/.local/share/acap-received"
  listen = "127.0.0.1"
  port = 8767
  [receive.peers.mac]
  host = "127.0.0.1"
  token_file = "~/.config/acap/keys/mac"

Token: 64 random lowercase hex digits in a private file (see WALKTHROUGH.md).
Each receipt identifies directory/mac/<archive_id>/archive.sqlite.
Example: acap --config desktop.toml receive""")
    if len(sys.argv) == 1:
        parser.print_help()
        parser.exit(2)
    args = parser.parse_args()
    if args.action == "run" and not 1 <= args.every_hours <= 24 * 365:
        parser.error("--every-hours must be between 1 and 8760")
    return args


def location(value):
    if not isinstance(value, str) or not Path(value).expanduser().is_absolute():
        raise ValueError("config paths must be absolute or start with ~/")
    return Path(value).expanduser()


def sources(config):
    if "sources" in config and "source" in config:
        raise ValueError("use [sources] or the single OpenCode source, not both")
    default = config.get("source", "~/.local/share/opencode/opencode.db")
    paths = config.get("sources", {"opencode": default})
    if not paths or not isinstance(paths, dict) or paths.keys() - readers.BY_SOURCE.keys():
        raise ValueError("set [sources] using one or more of: " + ", ".join(readers.BY_SOURCE))
    paths = {name: location(value).resolve() for name, value in paths.items()}
    stores = {readers.store_path(name, path) for name, path in paths.items()}
    if len(stores) != len(paths):
        raise ValueError("list each native store only once, even when CLI and Desktop share it")
    return paths


def _path_forms(path):
    forms = {path}
    try:
        forms.add(path.resolve())
    except (OSError, RuntimeError):
        pass
    if sys.platform == "darwin":
        return {Path(_mac_fold(str(p))) for p in forms}
    return forms


def isolated_targets(config, main_archive):
    if "isolated" not in config:
        return {}
    raw = config["isolated"]
    if not isinstance(raw, dict) or not raw:
        raise ValueError("set [isolated.NAME] with archive and roots")
    seen_archives = _path_forms(main_archive)
    seen_roots = []
    targets = {}
    for name, entry in raw.items():
        if not isinstance(name, str) or not _TARGET_NAME.fullmatch(name):
            raise ValueError("set [isolated.NAME] with an alphanumeric target name")
        if (not isinstance(entry, dict) or entry.keys() - {"archive", "roots", "exclude"}
                or not {"archive", "roots"} <= entry.keys()):
            raise ValueError(f"isolated.{name}: set archive, roots and optional exclude")
        target_archive = location(entry["archive"])
        if ".." in target_archive.parts:
            raise ValueError(f"isolated.{name}: archive must not contain '..'")
        roots = entry["roots"]
        exclude = entry.get("exclude", [])
        if not isinstance(roots, list) or not roots or not isinstance(exclude, list):
            raise ValueError(f"isolated.{name}: roots must be a nonempty array and exclude an array")
        root_paths = [location(p) for p in roots]
        exclude_paths = [location(p) for p in exclude]
        if any(".." in p.parts for p in (*root_paths, *exclude_paths)):
            raise ValueError("use absolute work directories without '..'")
        archive_forms = _path_forms(target_archive)
        if seen_archives & archive_forms:
            raise ValueError("each archive and isolated target must use its own archive directory")
        seen_archives.update(archive_forms)
        root_forms = set().union(*(_path_forms(p) for p in root_paths))
        for other_forms in seen_roots:
            if any(a.is_relative_to(b) or b.is_relative_to(a) for a in root_forms for b in other_forms):
                raise ValueError("isolated targets must have disjoint roots")
        seen_roots.append(root_forms)
        targets[name] = {"archive": target_archive, "roots": root_paths, "exclude": exclude_paths}
    return targets


def scan(db, name, path, scope, *, isolated=None):
    counts = Counter()
    prior = {r[0] for r in db.execute(
        "SELECT DISTINCT session_id FROM revisions WHERE source=? AND kind='session'", (name,)
    )}

    records = readers.read(name, path, scope, counts, prior)
    result = archive.capture(db, name, records, counts, location=str(path))
    # "new: ..." names a record that is also counted as unreadable or unknown_field.
    gaps = sum(n for key, n in counts.items()
               if key not in {"sessions", "excluded_sessions"} and not key.startswith("new: "))
    receipt = {"source": name, **result, "gaps": gaps}
    if isolated is not None:
        receipt = {"isolated": isolated, **receipt}
    print(json.dumps(receipt), flush=True)
    if gaps and not scope.all_work:  # There, acap check decides.
        label = f"{isolated}: {name}" if isolated is not None else name
        print(f"acap: {label} saved with gaps; see counts for held or unsupported records", file=sys.stderr)
        return 3
    return 0


def run(args):
    try:
        with args.config.open("rb") as file:
            config = tomllib.load(file)
    except FileNotFoundError:
        example = args.action if args.action in ("sync", "receive") else "capture"
        raise ValueError(f"config not found: {args.config}; see acap {example} --help for an example") from None
    if args.action in ("sync", "receive"):
        from .integrations import deliver
        return deliver(args.action, config, location)
    allowed_keys = {"archive", "source", "sources", "roots", "exclude", "isolated",
                    "sync", "all_work", "external_tools", "stub_media"}
    if config.keys() - allowed_keys or "archive" not in config:
        raise ValueError("use archive, roots, exclude, optional [isolated.NAME] or Linux all_work, [sources] and optional [sync]")
    directory = location(config["archive"])
    targets = isolated_targets(config, directory)
    selected = getattr(args, "isolated", None)
    if selected is not None and selected not in targets:
        raise ValueError(f"unknown isolated target: {selected}")
    if args.action == "snapshot":
        target_dir = targets[selected]["archive"] if selected is not None else directory
        result = archive.snapshot(target_dir, args.directory.expanduser().absolute())
        print(json.dumps(result))
        return 0
    if args.action == "status":
        target_dir = targets[selected]["archive"] if selected is not None else directory
        print(json.dumps(archive.status(target_dir)))
        return 0

    all_work = config.get("all_work", False)
    external_tools = config.get("external_tools", False)
    stub_media = config.get("stub_media", False)
    if all_work and targets:
        raise ValueError("choose all_work or isolated archives, not both")
    roots = config.get("roots")
    exclude = config.get("exclude", [])
    if not isinstance(exclude, list) or (roots is not None and not isinstance(roots, list)):
        raise ValueError("roots and exclude must be arrays of work directories")
    if not all_work and roots is None and not exclude:
        raise ValueError("set roots or provide a nonempty exclude list")
    base_roots = None if roots is None else [location(p) for p in roots]
    base_exclude = [location(p) for p in exclude]
    all_isolated_roots = [r for target in targets.values() for r in target["roots"]]
    scope = Scope(base_roots,
                  [*base_exclude, *all_isolated_roots],
                  all_work=all_work,
                  external_tools=external_tools,
                  stub_media=stub_media)
    isolated_scopes = {}
    for name in sorted(targets):
        other_roots = [r for other, info in targets.items() if other != name for r in info["roots"]]
        isolated_scopes[name] = Scope(targets[name]["roots"],
                                      [*targets[name]["exclude"], *other_roots],
                                      external_tools=external_tools,
                                      stub_media=stub_media,
                                      inherited_exclude=base_exclude)
    paths = sources(config)
    if args.action == "check":
        if not scope.all_work:
            raise ValueError("check needs all_work = true; under roots or exclude, records are missing on purpose")
        return check.run(directory, paths, args.known)
    jobs = [(selected, targets[selected]["archive"], isolated_scopes[selected])] if selected is not None else [
        (None, directory, scope),
        *((name, targets[name]["archive"], isolated_scopes[name]) for name in sorted(targets)),
    ]
    results = []
    for isolated_name, target_dir, target_scope in jobs:
        with archive.writer(target_dir) as db:
            for name, path in paths.items():
                label = f"{isolated_name}: {name}" if isolated_name is not None else name
                try:
                    results.append(scan(db, name, path, target_scope, isolated=isolated_name))
                except archive.SourceChanged as exc:
                    print(f"acap: {label}: {exc}", file=sys.stderr)
                    results.append(1)
                except (OSError, ValueError, TypeError, KeyError, OverflowError, RuntimeError, sqlite3.Error) as exc:
                    # An adapter error can contain raw source material. Report only its class.
                    error = getattr(exc, "sqlite_errorname", type(exc).__name__)
                    print(f"acap: {label}: {error}; check source, archive and free space, then retry",
                          file=sys.stderr)
                    results.append(1)
    return 1 if 1 in results else max(results)


def main():
    os.umask(0o077)
    args = command_line()
    try:
        while True:
            result = run(args)
            if args.action != "run":
                return result
            time.sleep(args.every_hours * 3600)
    except sqlite3.Error as exc:
        code = getattr(exc, "sqlite_errorname", "SQLite error")
        print(f"acap: {code}; check the archive and free space, then retry",
              file=sys.stderr)
    except (OSError, HTTPException) as exc:
        if args.action in ("sync", "receive"):
            print(f"acap: {type(exc).__name__}; check private files and receiver address, then retry",
                  file=sys.stderr)
            return 1
        print(f"acap: {exc}", file=sys.stderr)
    except ValueError as exc:
        print(f"acap: {exc}", file=sys.stderr)
    except KeyboardInterrupt:
        print("acap: interrupted; committed records are safe to retry", file=sys.stderr)
        return 130
    return 1


if __name__ == "__main__":
    sys.exit(main())
