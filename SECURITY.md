# What goes into a backup?

An archive can contain prompts, source code, command output, images,
working directories, session links and saved memories from several tools.
Someone who can read the archive can read those records without the
original applications. Treat snapshots and received copies the same way.

## Choose the scope before capture

Use narrow `roots` and set `exclude` before the first scan. Both lists
include subfolders. Exclusions win. **Removing `roots` while keeping a
nonempty `exclude` list expands capture to every other eligible location**
in the configured stores, including future projects.
ACap checks workers independently and holds records when it recognizes
mixed or unresolved sources. An excluded worker's text can still turn up
in a paste that doesn't identify where it came from.

Linux `all_work = true` opts into all work in the configured stores.
It removes path and incidental session-reference restrictions, including
on recorded tool commands and results. The OpenCode reader still skips
`openchamber_secret` and opaque provider replay. It masks recognizable
credential fields and text in conversation records and checks again before
writing. An assignment can mask the rest of a line. A masked tool marks
both records `credential_masked`; counts use `masked_tool` per interaction
and `masked_message` per other affected row. Treat this archive as sensitive.

On macOS, ACap excludes `~/Library`, rejects symlinked work paths and
excludes `_planner`, iCloud Drive and Mobile Documents trees. On Windows
it skips work paths through junctions and other reparse points. On Linux
and Windows it checks both the observed work path and its resolved target.
A link that's already gone may be impossible to reconstruct.

On macOS, `external_tools = true` before `[sources]` permits paths outside
the session roots in recorded tool inputs, outputs and successful Claude
hook commands. The reader still
checks exclusions, aliases, credentials and cross-session references.
It never opens those operands. Session and worker locations still have to
qualify independently under the configured scope. The default is off.

`[isolated.<name>]` sections route their `roots` into separate, local-only
archives with their own SQLite databases. Isolated roots are automatically
added to the main archive's exclusions and text checks, and isolated archives
inherit the top-level `exclude` list plus all other isolated roots (carving out
only their own `roots` from an excluded ancestor directory, while keeping
siblings excluded). Mixed sessions spanning main and isolated roots are held
out of both archives. `acap sync` only transfers the main `archive` and never
sends isolated archives.

Readers filter recognizable credentials, encrypted reasoning and opaque
provider data. They can't reliably identify secrets in arbitrary text,
binary attachments or encoded output. Path checks on shell commands are
also best effort: indirect forms such as `cd "$DIR"`, `bash -lc "..."`
and `grep -r x .` can still get through. A scan with zero reported gaps
isn't a guarantee that the result is safe to share.

When a harness starts using a format ACap doesn't know, the rest of the record
is still saved. With `roots` or `exclude`, only the names of the unknown parts
are kept with it. With `all_work = true` their content is kept too, after
masking credentials and taking out encrypted reasoning and provider data.

Changing the rules affects future captures. It **doesn't remove old
revisions**. If two sets of work must never travel together, give them
separate archives from the start.

## Local access

ACap trusts your OS account, configuration, executable search path and
local filesystem. The archive is ordinary, unencrypted SQLite. Use a
private local directory on a filesystem that enforces ownership and
supports SQLite WAL. Keep the live database out of synced folders.

Let ACap create the archive and snapshot directories. Database files,
SQLite sidecars and delivery tokens must be regular files with one link.
On Linux and macOS the directories must be yours with mode `0700` and
the files yours with mode `0600`.

On Windows, choose a folder under your own profile on local NTFS. ACap
creates a private directory whose access rules apply to new files. It
checks ownership and rejects access grants to anyone other than your
account and Windows SYSTEM. Keep the parent path somewhere other users
can't rename or replace it. ACap rejects junctions in the destination.

These checks don't isolate processes running as your user, block system
administrators or protect a disk someone can read offline.

## Optional network delivery

Only `receive` listens for connections. `sync` transfers **all saved
revisions** the receiver lacks, including records excluded since capture.
The receiver trusts authorized senders to supply their own history.
Use a distinct token and stable peer name for each sender. To revoke a
peer, remove its entry and restart the receiver.

The protocol is HTTP with a bearer token. It relies on Tailscale for
encryption and peer routing. ACap checks the address range, not whether
Tailscale owns the route. Verify the destination and restrict access to
the receiving port on your tailnet. For loopback tests, use a machine
where you trust other processes that could bind that port. The receiver
checks the sender's address and token; the token doesn't authenticate
the receiver to the sender.

## Reporting a problem

For a suspected vulnerability, use GitHub's private vulnerability
reporting option if available. Keep live histories, tokens, screenshots
and database files out of public issues. For a reader bug, a small
invented record, the application version and the relevant gap counts
usually give enough information to reproduce it.
