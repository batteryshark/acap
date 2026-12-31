# ACap · local capture and optional delivery

[First capture](README.md#back-up-a-project) · [Delivery](#incremental-delivery) · [Recovery](#what-if-the-process-dies) · [SQL examples](#what-can-an-ordinary-sqlite-reader-recover)

## Platform support

Use Python 3.11 or newer on Linux, macOS or Windows. On Python 3.11–3.13
put `zstd` on your `PATH` to read compressed Codex rollouts. Python 3.14
can read them directly.

On Linux and macOS, `bin/acap` runs from the checkout. On Windows, install
with `py -m pip install .` and use `py -m acap` wherever you see `bin/acap`
below. For example, in PowerShell:

```powershell
py -m acap --config work.toml capture
py -m acap --config work.toml status
py -m acap --config work.toml snapshot "$HOME/backups/acap-first"
```

Use forward slashes in TOML, for example `roots = ["D:/Work"]`. Put the
archive on a local NTFS drive and let ACap create its directory. Avoid
shared or synced folders. Windows work paths are checked case-insensitively;
ACap skips junctions and other reparse points. Snapshots are standalone
SQLite files you can read on any of the three systems.

## Choose the stores to read

`bin/acap capture` reads the configured stores once. `bin/acap run` repeats
in the foreground, waiting 24 hours after each pass by default. Use
`bin/acap run --every-hours 12` to change the interval. Each pass reloads
the config. `bin/acap status` reports the latest scan per source, including
unfinished scans. No service installation is needed.

Example `~/.config/acap/config.toml` (include only the stores on this machine):

```toml
archive = "~/.local/share/acap"
roots = ["~/Projects"]
exclude = ["~/Projects/private"]

[sources]
opencode = "~/.local/share/opencode/opencode.db"
claude-cli = "~/.claude/projects"
codex-cli = "~/.codex"
antigravity-cli = "~/.gemini/antigravity-cli"
antigravity-desktop = "~/.gemini/antigravity"
```

Each `roots` and `exclude` entry includes its whole directory tree.
Excluding `~/Projects/private` also excludes `~/Projects/private/client`
but leaves `~/Projects/private-tools` eligible. Exclusions win.

To include every eligible location in the configured stores, omit `roots`
and supply a nonempty `exclude` list. This includes new projects and, on
Windows, other local drive letters. The macOS limits below still apply.
An explicit `roots = []` is an error, as is omitting both lists. ACap
uses the locations in agent records and never walks these directories
looking for sessions.

Register a shared CLI/Desktop store just once. `~/.claude/projects` includes
transcripts created by Desktop. To select Desktop through its session
pointers instead, use `claude-desktop = "~/Library/Application Support/Claude/claude-code-sessions"`
on macOS. For a separate Codex Desktop home, use `codex-desktop` with the
directory containing `sessions` or `archived_sessions`.

Source names distinguish sessions even when two stores use the same ID. The first
saved or completed scan binds each source name to its resolved path. A
changed path requires the original store or a separate archive.
`source = "/absolute/path/to/opencode.db"` without `[sources]` selects
OpenCode alone. Compressed JSONL uses Python 3.14's `compression.zstd`
or the `zstd` executable on earlier Python versions.

On macOS, `~/Library`, symlinked work paths, `_planner` and iCloud locations
are always excluded. Use `exclude` for additional paths. See
[local access](SECURITY.md#local-access) for directory and file permissions.

To capture selected paths into separate local-only archives without mixing them
into the main archive, add one or more `[isolated.<name>]` sections with an
explicit `archive`, non-empty `roots`, and optional `exclude`. Isolated roots
must be disjoint across targets and each target must use its own archive
directory. Isolated roots are automatically excluded from the main archive, and
each isolated target inherits top-level exclusions (carving out only its own
roots from an excluded parent folder, while keeping siblings excluded) plus
every other isolated target's roots. `capture` and `run` scan the main archive
followed by each isolated target (tagging isolated receipts with `"isolated"`
and propagating exit 3 on gaps); pass `--isolated <name>` to `capture`, `run`,
`status` or `snapshot` to target one isolated archive directly. `sync` only
sends the main `archive`.

`bin/acap --config work.toml capture` uses alternate settings. Each source
has its own receipt. An unavailable source does not prevent the other
readers from committing. `bin/acap snapshot ~/backups/acap-today` writes a
standalone `archive.sqlite` in a fresh directory.

Exit 0 means the operation finished without reported gaps, 3 means a scan
finished with gaps, 1 means failure, 2 means incorrect invocation. With
`all_work = true` a finished capture exits 0 and `acap check` decides: 3 means
a source holds something that the archive doesn't. Counts
are aggregate signals; several can describe the same session. A removed
or newly excluded session does not erase old evidence. A snapshot includes
that history. `latest` is not a list of records still present or authorized
for onward distribution.

### Reading a receipt

`capture` writes one JSON object per completed source to stdout.
`status` returns a JSON array with the newest scan for each source.
For example, a scan of a small OpenCode store might report:

```json
{"source":"opencode","scan":1,"checked":7,"saved":7,"counts":{"sessions":2,"excluded_sessions":3},"gaps":0}
```

`sessions` counts eligible sessions, not messages. Here, three other
sessions fell outside the selected scope. Neither count contributes to
`gaps`. Other counts tell you what needs attention:

| Count | What to check |
| --- | --- |
| `partial_tail` | A writer may still be appending a JSON line. Scan again when it finishes. |
| `previously_saved_now_unavailable` | Check for a moved session, a missing store record or a rule change. |
| `legacy_history` | OpenCode V2 records can be saved alongside older message tables that ACap can't read. |
| `unknown_memories_version` | Codex has an unfamiliar memory store. Keep the original until a reader supports it. |
| `credential` | A record matched a credential check and was held back. |
| `masked_tool` / `masked_message` | Linux all-work mode kept an OpenCode tool interaction or other conversation row with credential masking. |
| `unsupported_session_inbox` | An unrecognized inbox layout or entry. Supported synthetic shell notifications have kind `queued`, slot `inbox`; the sequence is enqueue order, not delivery. |
| `unknown_field` / `unreadable` | A new format. The record is saved, with the part ACap doesn't know under `not_understood`. A record that is new as a whole has kind `unknown`. Once a reader learns the format, the next capture adds the proper version as a revision. |
| `unstorable` | An event could not be encoded for SQLite or JSON (look for a file name that is not valid UTF-8). The rest of the scan still finishes. |
| `location` | A work location, tool operand, or recognized path reference failed a scope check. A session can qualify while individual calls do not. |
| `relay` | A referenced session could not be verified in scope. This includes IDs mentioned in tool results. |

For OpenCode, test coverage by matching native call IDs, not just session
counts. Screening either half of a tool interaction can withhold both.
Only the first blocking check is reported. Counts do not establish that
the content was personal or that a detected credential was real.

If a source fails, check stderr and `status`. `finished: null` means a
scan started but hasn't completed. Fix the cause and run `capture` again.

## Incremental delivery

`capture` and `run` only save locally. `sync` copies the full saved history
to the receiver on first use, including older revisions, then only pending
commits. Sync is one way. Schedule it separately from capture.

These examples use `127.0.0.1` so you can try both ends on one machine.
For two machines, replace `listen` and `[sync].host` with the receiver's
Tailscale IPv4 address. Set `[receive.peers.mac].host` to the sender's.
HTTP relies on Tailscale for encrypted transport and peer routing.
Read the [network assumptions](SECURITY.md#optional-network-delivery).

Give each sender a separate random 32-byte secret written as 64 lowercase
hex digits. Provision the same value privately on both hosts. Use the same
[access rules](SECURITY.md#local-access) as for the archive. Run this in
Python from the checkout on **one** machine to create a new token without
printing it or replacing an existing one:

```python
import os, secrets
from pathlib import Path
from acap import private

os.umask(0o077)
keys = Path.home() / ".config/acap/keys"
private.directory(keys)
with (keys / "mac").open("x") as token:
    token.write(secrets.token_hex(32) + "\n")
```

On the other machine run through `private.directory(keys)`, then copy the
token into that directory without preserving the source permissions.

On Linux, start `bin/acap --config desktop.toml receive` with a separate
`desktop.toml`:

```toml
[receive]
directory = "~/.local/share/acap-received"
listen = "127.0.0.1"
port = 8767

[receive.peers.mac]
host = "127.0.0.1"
token_file = "~/.config/acap/keys/mac"
```

`mac` is the receiver's stable name for the sending machine. Keep the name
when rotating its token or updating its address. The receiver checks both
the incoming address and token. A sender cannot specify an origin or path.

On the Mac, add this to the capture config:

```toml
[sync]
host = "127.0.0.1"
port = 8767
token_file = "~/.config/acap/keys/mac"
```

After `bin/acap --config work.toml capture`, run
`bin/acap --config work.toml sync`. Exit 0 confirms durable
receipt through the printed `commit` and `revision`. `commits_sent = 0`
means the desktop already had everything through the start of this sync.
An unchanged capture can send two commits (start and finish) with zero
new revisions. Check the scan counts separately for gaps.

The receiver stores `mac/<archive_id>/archive.sqlite` below `directory`.
For `status` or `snapshot` on Linux, use a config with just `archive` set
to the directory containing that file. A replica cannot be used for capture.
Take verified snapshots for backup. A receipt only confirms storage at
the receiver.

### Retry and restore

`sync` reads the [receiver's](acap/integrations/receiver.py) last commit
and checks its revision number and digest against the local archive. It
streams one commit per POST. The receiver verifies the row sequence, scan
progress and digest before committing. A lost reply is safe to retry.
The receiver limits a wire record to 128 MiB and a commit to 8 GiB.
Oversized input stops that stream; it is never skipped.

Snapshots retain the archive ID. Restoring the receiver to an older
matching snapshot lets the sender refill the missing suffix. If the
sender is behind or disagrees, preserve both copies and compare snapshots
before resuming. A fresh local archive starts a distinct stream. Use a
single writer per identity; a cloned archive is not a new identity.

`status` and `snapshot` can read v1. Keep a v1 snapshot before upgrading:
the first capture upgrades the archive in one transaction. It reads old
revisions once and creates one commit per surviving scan receipt. V1 did
not retain intermediate progress. Older ACap builds cannot open v2.

### Reading received changes

Open a read transaction. Read `identity(origin,id)` and the newest
`commits(id,through_revision,digest)`. For each origin and archive,
check that the previously imported commit and digest still match before
advancing. Read new revisions, including intermediate changes:

```sql
SELECT r.*, s.location
FROM revisions r JOIN scans s ON s.id = r.scan
WHERE r.id > :previous_revision AND r.id <= :through_revision
ORDER BY r.id;
```

Refresh `scans` even when the revision number is unchanged. Each commit's
`header` also preserves `[commit_id, previous_digest, scan_row]` as JSON,
with the archive ID in the first commit's previous-digest position. Finish
the read transaction. Store the import and its cursor together; the replay
key is `(origin, archive_id, revision_id)`. When combining new records
with an older export, verify the originating machine, store and native
session ID. An ID alone can refer to two unrelated sessions.

## When a harness changes

The readers select formats from the records. The dates and builds in their
module headers describe evidence, not a version allowlist.

- OpenCode checks V2 tables and columns and reports adjacent legacy or
  unfamiliar versioned layouts. A newer client can still write V2.
  The reader doesn't import 1.x message tables.
- Claude keeps legacy and nested workers. An unfamiliar transcript in a
  project makes shared memory attribution uncertain.
- Codex keeps legacy, enveloped and compressed rollouts. An unknown memory
  store reports a gap. Uncertain thread routing holds that store's sessions.
- Antigravity checks each step's format, including implicit format 0.
  A matching log cannot override an unsupported database step.

One reader per harness reads every format so far. A dated sample of each, such
as `tests/formats/opencode-20261222.json`, keeps the old ones working. To add
a format, [drop in a file](tests/test_formats.py). An entirely new location can
still evade discovery.

[`acap check`](acap/check.py) finds what a reader doesn't notice. It lists each
source in a few lines of its own, down to one key per record, and names the
kinds that have no counterpart in the archive. Give a new exception a reason
there. A `note:` line names something the last capture saved without
understanding it. It ends once the reader knows it, leaves it out on purpose, or
the original is gone. [These tests](tests/test_future.py) feed all four readers formats that
don't exist yet.

## Where to start in the code

For a harness format, start at [the seven source names](acap/readers/__init__.py)
and follow the matching `read` function. Each reader yields
[`Event`](acap/archive.py) values and counts gaps. The readers share
[JSONL and sidecar handling](acap/readers/streams.py).

For behavior common to every harness, start in [the CLI](acap/__main__.py).
It passes [scope rules](acap/scope.py) to the reader and its events to
[the archive](acap/archive.py). [Private storage](acap/private.py) checks
the destination before SQLite opens it.

## Run the whole trial

Run `./demo` (`py demo` on Windows) from this checkout. It builds
disposable stores and runs the CLI. Delivery uses loopback only. No account,
model or existing history is needed. `python3 -B -m unittest discover` runs
the full suite.

1. [Daily capture and recovery](tests/test_sources.py). The first test
   advances the clock at the sleep boundary and changes an exclusion. The
   second uses the same session ID in six stores. The seven source receipts
   add up to 21 new records, then zero. SQLite finds all seven in the copy.
2. [Claude](acap/readers/claude.py) distinguishes workers by parent, workflow and
   agent ID. Two workers can have the same agent ID. A disallowed contributor
   holds the mixed workflow summary, not the eligible sibling's history.
   Full outputs are read only from that session's native `tool-results`.
3. [Codex](acap/readers/codex.py) reads rollouts, including zstd, even if the item
   projection is empty. The demo revises one eligible memory and checks
   mixed project roots. Indexes and state databases supplement the rollout.
4. [Antigravity](acap/readers/antigravity.py) starts with database steps. Look for
   `make check`, `make: failed` and `execution stopped` after both original
   stores are gone. The last is a type 17 error missing from the transcript.
   The [trajectory decoder](acap/readers/antigravity_trajectory.py) selects visible fields by step type.
5. Unsafe destinations, a missing source, interrupted scans and disk-full
   failures exercise the same writer used by all four reader families.
6. [Delivery](tests/test_delivery.py) drops a reply after a durable commit,
   resumes, then restores A → B → A and a worker from a desktop snapshot.
   The historical mapping is a fixture. A divergent sender stops.

The schedule controls **reads** as well as writes. An unchanged pass still
reads source evidence and compares it with saved revisions. Claude and
Codex make two passes to establish scope and recheck the observed rows.
Only changes and receipts are written. Each snapshot writes a full copy.

## Follow one OpenCode result

The [fixture](tests/test_capture.py) starts with a lead, a worker and
three other sessions: an excluded folder, a link into it and a sibling
outside the root. The worker inspected a ZIP. The first scan saves seven
records: a project, two sessions, an instruction, an assistant message, a
call and its result.

Removing the ZIP changes nothing. Reusing the filename with different
contents also changes nothing. The evidence is what OpenCode recorded.
Add three identical prompts at different positions and change only the
result. The next scan saves **four** revisions. Repeat: zero.

## Where can a record get stopped?

1. [`run`](acap/__main__.py) loads the TOML file and requires either
   selected roots or an explicit list of exclusions.
   [`private.py`](acap/private.py) checks the destination before SQLite
   opens it. On Windows, [the filesystem adapter](acap/windows.py) uses
   inheritable access controls. On Linux and macOS the CLI sets umask 077
   and verifies private modes. Unsafe existing paths fail instead of being
   repaired.
2. [`locations`](acap/readers/opencode.py) checks each session's directory,
   project and known location switches in one read transaction. A worker
   qualifies independently. A fork may replay its source, so an unresolved
   fork stays out. Exclusions apply to observed paths and resolved targets.
3. [`opencode_events.py`](acap/readers/opencode_events.py) separates the tool input from its
   result. [`hold`](acap/scope.py) checks recognizable credentials,
   paths and session references before either reaches the archive. A held
   message also withholds its parts. A gap contributes a count, not its text.
   The demo shows a denied relay, a credential, an outside directory and
   malformed JSON alongside a message that survived. Native `tool-output`
   files and linked blobs are distinct from user files mentioned by tools.

## What if the process dies?

[`capture`](acap/archive.py) creates an unfinished scan. Every 512
changes it commits the new revisions and counters together. Only the final
commit sets `finished`. The demo uses five changes per batch and kills a
writer during batch four. The first 15 records survive. The next scan starts
from the source again and saves the remaining ten. There is no cursor that
can skip an older edit.

[`snapshot`](acap/archive.py) pins a read transaction, uses SQLite's
backup API, reopens just the staged file and checks the scan boundary,
integrity and foreign keys. It renames the file under the destination lock.
The copy can contain an unfinished scan: its receipt says `finished: null`.
Copying a live `archive.sqlite` alone can silently miss committed WAL rows.

## What can an ordinary SQLite reader recover?

`scans` holds receipts. `revisions` is append-only. `latest` selects the
last **saved** revision of each `(source, session_id, item_id, ordinal, slot)`.
Project and memory records can have an empty session ID. Session rows have
an empty item ID. Look for `directory` and, where known, `parent_id` in
their JSON. A numbered revision belongs to one occurrence, not the entire
session. For deterministic history through a given scan, filter **before**
selecting the last revision:

```sql
WITH observed AS (
  SELECT *, row_number() OVER (
    PARTITION BY source, session_id, item_id, ordinal, slot ORDER BY rev DESC
  ) AS position
  FROM revisions WHERE source = :source AND session_id = :sid AND scan <= :scan
)
SELECT kind, seq, item_id, ordinal, slot, data
FROM observed WHERE position = 1
ORDER BY seq, item_id, ordinal, slot;
```

`seq` orders records within the native stream. Claude uses transcript UUIDs
or physical lines and block positions; workflow journals have their own
sequence. Codex uses rollout page and line, preserving native ordinals and
the distinction between `event_msg` and `response_item`. The same reply
can occur in both. Antigravity uses step index and individual call positions.
Use `call_id` within the source and session to link tool events where present.
Timestamps inside JSON retain their native units; scan times are UTC.

In OpenCode, message IDs identify occurrences. Ordinal −1 is the
message header; parts use their native ordinal. A tool has the default slot
for input and `result` for output. A change of `kind` is still a revision.
Instructions have their own slot. Native timestamps are OpenCode milliseconds.

```sql
SELECT session_id, item_id, ordinal, rev,
       json_extract(data, '$.payload.content[0].text') AS output
FROM revisions WHERE source = 'opencode' AND kind = 'tool_result' ORDER BY id;
```

The demo restores `original`, then `original: missing fixture`. A separate
[failure query](tests/test_capture.py) joins worker, call and result by
identity to recover the parent, directory, command name and failure.

For limits on identifying mixed material, aliases and credentials, see
[what goes into a backup](SECURITY.md).
