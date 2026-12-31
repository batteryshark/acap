<h1 align="center">
  <img src="assets/acap-logo.png" width="430" alt="ACap — a courier pigeon carrying a transcript">
</h1>

**ACap (Agent Capture) backs up your coding agent history across OpenCode,
Claude Code, Codex and Antigravity.**

Git has the code you shipped. The discussion about why you built it that
way, the approaches you ruled out and the test that finally caught the bug
may be scattered across a dozen sessions in three different apps.

ACap keeps that work together in a local SQLite archive. Pick the projects
you care about and let it run daily. It saves new sessions and changes to
existing ones, including the work subagents did, and keeps earlier versions.
You can search the history with SQL years later, even if you've switched
tools or no longer have the original machine.

Local capture works offline. If you work on several machines, you can
[collect their archives in one place](WALKTHROUGH.md#incremental-delivery)
over Tailscale.

## Try it on disposable history

ACap runs on **Linux, macOS and Windows** with Python 3.11 or newer.
Python 3.14 includes support for compressed Codex history.

```sh
git clone https://github.com/batteryshark/acap.git
cd acap
```

On Linux or macOS:

```sh
./demo
```

On Windows, run these in PowerShell. Installation brings in `pywin32`
for file permissions and locking.

```powershell
py -m pip install .
py demo
```

The demo runs the real CLI against seven sample stores. The first pass
saves 21 records. The second saves zero. It then recovers earlier tool
results and a worker's failed command from snapshots, and retries a
transfer after a lost reply. Everything runs locally.

## Back up a project

The examples use `python -m acap` from the checkout. On Windows you can
use `py -m acap`. To run `acap` from anywhere, install it with
`python -m pip install .` in a virtual environment.
[Platform details](WALKTHROUGH.md#platform-support)

Save this as `work.toml`. Change the project path and pick a source you
use. On Windows, `~/` means your user profile. Drive paths such as
`D:/Projects/widget` work too. The [example config](config.example.toml)
lists all seven sources.

```toml
archive = "~/.local/share/acap"
roots = ["~/Projects/widget"]
exclude = ["~/Projects/widget/private"]

[sources]
claude-cli = "~/.claude/projects"
```

`roots` selects sessions by where the work ran. **Each root includes all
its subfolders.** An `exclude` entry removes the whole subtree, even
inside a selected root.

To back up every eligible session in your configured stores except a few
folders, omit `roots` and set `exclude` before `[sources]`:

```toml
exclude = ["~/Projects/private", "~/Projects/scratch"]
```

This also covers new projects without a config change. ACap reads the agent's
own records, including messages, tool calls, failures, attachments and
memories it can attribute to that work. It doesn't walk your project
looking for files to back up.

To keep a project out of your main (and synced) archive while still capturing
it into its own local SQLite archive, add an `[isolated.<name>]` section:

```toml
[isolated.experiment]
archive = "~/.local/share/acap-isolated/experiment"
roots = ["~/_untracked/experiment"]
```

Isolated roots are automatically excluded from the main archive and never sent
by `acap sync`. If an isolated root lives inside an excluded parent folder (such
as `~/_untracked`), only that root is carved out; siblings remain excluded.
Use `--isolated <name>` with `capture`, `run`, `status` or `snapshot` to operate
on one isolated archive at a time.

On a dedicated Linux account where every project is work, set `all_work = true`
before `[sources]` instead of `roots`, `exclude` and `isolated`. This also keeps
recorded tool paths and session references outside the current project. See
[what gets masked](SECURITY.md#choose-the-scope-before-capture).

Start with one project. `claude-cli` includes Desktop sessions saved in
the same store. **The first capture writes history.** Check your
[exclusions](SECURITY.md#choose-the-scope-before-capture) before you run it.

```sh
python -m acap --config work.toml capture
python -m acap --config work.toml status
```

Each source gets a receipt. `checked` counts records compared with the
archive, `saved` counts new revisions, and `gaps` flags evidence ACap
couldn't capture. An unchanged second pass should save zero revisions.
**Exit 3 means the scan finished with gaps.** Look at `counts` to see why.

On Linux with `all_work = true`, run `acap check` after the capture instead.
It counts the records in each source with its own code and looks for them in
the archive. No output and exit 0 mean nothing is missing. Exit 3 comes with
one line per problem. `--known` lists what is left out on purpose, and why.

**When a format changes,** the check prints a `note:` line. Nothing is lost.
Find out what the new part is and teach the harness's reader, or add it to the
fields the reader leaves out. Then drop a small made-up sample of the format in
[`tests/formats/`](tests/test_formats.py), named by harness and date. The note
ends with the next capture.

For daily capture, run `python -m acap --config work.toml run` in the foreground.
It scans immediately, then waits 24 hours between passes. Anything the
agent creates and discards between scans can be lost.

## Read it without ACap

Take a snapshot in a fresh directory and check which sessions made it in
with the `sqlite3` CLI. Copying the live database file alone can leave
recent commits behind in SQLite's write-ahead log.

```sh
python -m acap --config work.toml snapshot ~/backups/acap-first
```

Open `archive.sqlite` in any SQLite browser, or run this in a POSIX shell:

```sh
sqlite3 -readonly -header ~/backups/acap-first/archive.sqlite <<'SQL'
SELECT source, session_id, json_extract(data, '$.directory') AS directory
FROM latest WHERE kind = 'session'
ORDER BY directory, source, session_id;
SQL
```

Remember part of an error message but not which agent you were using?
Run this against the snapshot:

```sql
SELECT DISTINCT source, session_id
FROM revisions
WHERE session_id <> '' AND data LIKE '%connection refused%';
```

This searches every saved revision, including earlier attempts.
Use `latest` for the last saved version of each record. The
[SQL walkthrough](WALKTHROUGH.md#what-can-an-ordinary-sqlite-reader-recover)
shows how to reconstruct a session and read earlier tool results.

The archive is private to your account and **unencrypted**. Adding an
exclusion later doesn't erase earlier captures. Back up the verified
snapshot somewhere you trust.

## Working across machines?

Run `acap receive` on the machine that holds your backups. After each
capture, run `acap sync` on the source machine to copy saved changes
one way over Tailscale.
Each machine keeps its own history, even when two agents use the same
session ID. Local capture works while the receiver is offline. See
[incremental delivery](WALKTHROUGH.md#incremental-delivery) for setup,
retries and recovery.

## License

[MIT](LICENSE). [Artwork and license scope](RIGHTS.md).
