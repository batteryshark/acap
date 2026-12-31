"""Shared JSONL and sidecar reads. Bad lines still occupy source positions."""
from contextlib import contextmanager
from hashlib import sha256
from itertools import islice
import json
import os
import shutil
import stat
import subprocess

BROKEN = "broken line"

try:
    from compression import zstd
except ImportError:  # Python 3.11–3.13
    zstd = None


def linked(path):
    if os.name != "nt":
        return path.is_symlink()
    try:
        return bool(path.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    except FileNotFoundError:
        return False


def store_files(folder, counts):
    """Don't descend into a linked directory, including Windows junctions."""
    if not folder.is_dir():
        return
    for path in sorted(folder.iterdir()):
        if linked(path):
            counts["unsafe_file"] += 1
        elif path.is_dir():
            yield from store_files(path, counts)
        else:
            yield path


def _zstd_bin():
    found = shutil.which("zstd")
    if found:
        return found
    for candidate in ("/opt/homebrew/bin/zstd", "/usr/local/bin/zstd"):
        if os.access(candidate, os.X_OK):
            return candidate
    return "zstd"


@contextmanager
def decompressed(raw):
    if zstd is not None:
        try:
            with zstd.open(raw, "rb") as stream:
                yield stream
        except (zstd.ZstdError, EOFError) as exc:
            raise OSError("incomplete zstd stream") from exc
        return

    # The decoder inherits this one open file, never a path from a record.
    with subprocess.Popen([_zstd_bin(), "-dcq"], stdin=raw, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        with process.stdout as stream:
            yield stream
        if process.wait():
            raise OSError("zstd decompression failed")


def open_source(path, *, sidecar=False):
    if os.name == "nt":
        from .. import windows
        return windows.open_source(path, sidecar=sidecar)
    if not sidecar:
        return os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    folder = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        return os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    finally:
        os.close(folder)


def native_bytes(path):
    """Read a reader-validated harness sidecar, never a link or changing file."""
    if path.resolve(strict=True) != path:
        raise ValueError("unsafe sidecar path")
    fd = open_source(path, sidecar=True)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("unsafe sidecar")
        if os.name != "nt" and info.st_uid != os.geteuid():
            raise ValueError("unsafe sidecar")
        data = file.read()
        after = os.fstat(fd)
        if (len(data) != info.st_size or after.st_ctime_ns != info.st_ctime_ns
                or after.st_mtime_ns != info.st_mtime_ns):
            raise ValueError("sidecar changed")
        return data


def recorded_lines(stream, record):
    # One digest per ~MiB of complete lines, even on a six-month transcript.
    while lines := stream.readlines(1024 * 1024):
        record.append((len(lines), sha256(b"".join(lines)).digest()))
        yield from lines


def verified_lines(stream, verify, counts):
    # A busy thread may never stop growing between discovery and capture.
    # Accept its inspected prefix, never new or rewritten rows under old scope.
    for size, digest in verify:
        lines = list(islice(stream, size))
        if len(lines) != size or sha256(b"".join(lines)).digest() != digest:
            counts["changed_during_scan"] += 1
            return
        yield from lines
    if stream.read(1):
        counts["changed_during_scan"] += 1


def json_rows(path, counts, *, record=None, verify=None, broken=False):
    """Yield physical line numbers and JSON objects. Never report source text.

    With broken, a complete line that isn't one is {BROKEN: its text}.
    """
    try:
        fd = open_source(path)
        with os.fdopen(fd, "rb") as raw:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                counts["unsafe_file"] += 1
                return
            stream = decompressed(raw) if path.suffix == ".zst" else raw
            with stream as lines:
                if record is not None:
                    lines = recorded_lines(lines, record)
                elif verify is not None:
                    lines = verified_lines(lines, verify, counts)
                for number, line in enumerate(lines, 1):
                    try:
                        obj = json.loads(line)
                        if not isinstance(obj, dict):
                            raise ValueError
                    except (ValueError, RecursionError):
                        whole = line.endswith(b"\n")
                        counts["unreadable" if whole else "partial_tail"] += 1
                        if whole and broken:
                            yield number, {BROKEN: line.decode(errors="replace")}
                        continue
                    yield number, obj
                after = os.fstat(fd)
                if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                    counts["changed_during_scan"] += 1
    except OSError:
        counts["unreadable_stream"] += 1
