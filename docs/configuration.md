# Configuration

The keys of `.guardrail.json` are listed in the [README](../README.md#per-project-configuration).
This page covers what doesn't fit there.

## Confirmations already given: `remember_approvals`

When you say yes to a file written outside the project, guardrail remembers it **for that
session, for two hours**: the other files of the same folder are not asked about. The
prompt says what a yes covers. In the home folder, and in the first folders of the disk
(`/opt`, `/srv`), it covers that file only.

It never covers a folder below, a secret, a home dotfile, the files that govern Claude Code
and guardrail, or a link. Another session starts from nothing. Every other confirmation is
asked every time: for a script that is launched all the time there is `allow_scripts`, below.

How the yes is known: the write ran, after the hook had asked about it (the hook on
`PostToolUse`). In the modes where nobody is asked nothing is noted. The notes are in
`~/.claude/guardrail.approvals/`, as hashes; the agent may not write there.

`"remember_approvals": false` in the project's `.guardrail.json`, or in `~/.guardrail.json`
for every project, asks every time.

## Approved scripts: `allow_scripts`

The hook reads every script that gets invoked, and if the script contains a
command that would be blocked, the outcome is a confirmation. On a build script
run twenty times a day that confirmation becomes noise, and noise teaches people
to approve without reading. `allow_scripts` removes it, but ties the exemption to
the **content**:

```json
"allow_scripts": [
  {"path": "scripts/build\\.sh", "sha256": "625f88e4…"}
]
```

```
/guardrail:approve scripts/build.sh    # reads, shows, records the fingerprint
sha256sum scripts/build.sh             # if you prefer to do it by hand
```

Without arguments, `/guardrail:approve` checks the existing approvals and reports
which fingerprints are stale, incomplete or orphaned.

If the script changes, the fingerprint no longer matches: the confirmation comes
back, with a notice saying the content is not the approved one. An entry without
`sha256` exempts nothing — "I trust this file forever" is not something this repo
can say. `deny_commands` still wins: a forbidden command stays forbidden even
inside an approved script, and the exemption covers only the content scan, not
the command that launches it (`rm -rf "$X" && bash build.sh` stays blocked).

A script over 256 KiB, or one the hook has no time to scan, asks for a confirmation
whatever it contains, because nobody read it. The same entry exempts it; above 2 MiB
nothing does. The init scripts of the version managers (`~/.nvm/nvm.sh`) need no entry.

## Agent extensions: `allow_extensions`

A skill or a plugin is instructions and code the agent obeys in every later
session, on every project. Installing one is checked like running a script: the
approval is tied to the **content**, never to a name or a URL.

```json
"allow_extensions": [
  {"name": "reviewer", "source": "https://github.com/acme/skills", "commit": "3f2c1ab…",
   "sha256": "8643520a…", "scanned": "2026-11-21", "scanner": "skillspector, static: 12/100"}
]
```

```
/guardrail:scan https://github.com/acme/skills    # copies, scans, shows, records the fingerprint
/guardrail:scan                                   # what is installed here, approved or not
python3 hooks/extensions.py fingerprint <folder>  # the fingerprint, by hand
```

Only `sha256` is read: the fingerprint of the folder (names, content and
executable bit of every file; `.git` left out). A folder with a link that leaves
it gets no fingerprint: what it would install is not all in the folder. Neither
does one with a FIFO, a socket or a device, a loop of links, or a subfolder that
cannot be listed: a folder that cannot be read whole is never approved. Nor is an
install with more than one operand (`npx skills add ./ok <URL>`): an approved
folder does not vouch for the words around it.
The other fields are notes for whoever reads the file later.

What the hook does with it, in every folder, active or not:

| Command | Outcome |
|---|---|
| `npx skills add <URL or owner/repo>` (also `bunx`, `pnpm dlx`, `npm exec`), `claude plugin marketplace add <remote>` | blocked: what a remote source serves at install time cannot be checked in advance |
| the same from a local folder whose fingerprint is approved, as the only command | allowed |
| the same together with other commands (`… && npx skills add ./copy`) | blocked: the folder is checked before the command runs, and what runs first could change it |
| the same inside a string passed to another shell (`bash -c '…'`, `ssh host '…'`) | blocked: the folder checked is this machine's, and may not be the one that shell installs from. On another machine the user installs it |
| `npx skills add --help`, `claude plugin install --help`, with no source, as the first command of the line and with no `$…` on it | allowed: nothing is installed |
| the same from a local folder not approved, or changed since the approval | blocked |
| `claude plugin install <name>@<marketplace>`, plugin kept inside a marketplace already on disk | allowed if that folder's fingerprint is approved, blocked otherwise |
| `claude plugin install` of a plugin the marketplace fetches from another repository, or without a marketplace | blocked |
| `claude plugin update`, `claude plugin marketplace update`, `npx skills update` | blocked: an update is new content, and goes through `/guardrail:scan` again |
| `git clone <url>` straight into a `.claude/skills` folder | blocked |

The outcome is a block and not a confirmation because a prompt shows the command,
not what the extension contains: the approval has to follow a reading of it, and
`/guardrail:scan` is where that happens.

`allow_extensions` counts **only in `~/.guardrail.json`**. A project's
`.guardrail.json` arrives with the project: if it counted, a cloned repository
could approve the very skill it ships.

At session start guardrail fingerprints the user-level skills (`~/.claude/skills`),
the installed plugins and what Claude Code syncs from the claude.ai account
(`<name>@synced`), and reports once per content those that are not approved. It is
the only way to notice an install made by hand: `/plugin install` in the interface,
or a command typed in a terminal, pass through no hook. Nor does a sync: what is
turned on for the account is downloaded, and updated, when Claude Code starts. Project
skills (`<repo>/.claude/skills`) stay out: they arrive with the code and are
reviewed with it.

`/guardrail:scan` uses [SkillSpector](https://github.com/NVIDIA/SkillSpector) when
it is installed, static analysis only unless the user chooses a model provider,
and always reads the extension itself as well. Without SkillSpector the reading
is the whole review. guardrail does not install it and never calls it from a hook.

**Stated limits**: an installer the hook does not know by name is not seen, and
neither is a copy made with `cp` or an archive unpacked into `~/.claude/skills`
(those writes ask for confirmation, as before, and the session-start check
reports what arrived). A folder with more than 5,000 files or 64 MiB gets no
fingerprint and is blocked. After a `cd` to a folder built by the shell (`cd "$DIR"`)
a clone is blocked unless it names an absolute destination: where it would land
cannot be read. The check
and the install are two moments: a second process that changes the approved folder
in between is not seen, and the session-start check is what reports the result. MCP servers (`claude mcp add`) are not covered.

## Shared lists and environment variables

The lists add up with those in `~/.guardrail.json`, if it exists, which however
does not turn guardrail on by itself (see the README).

- `GUARDRAIL_CONFIG=<file>` replaces both files and turns guardrail on
  everywhere (used by the tests).
- `GUARDRAIL_DISABLE=1` switches the hook off; the choice is recorded in the log.
  Masking does not follow it: it is switched off by removing the map.
- `GUARDRAIL_LOG=<file>` writes the decisions there instead of
  `~/.claude/guardrail.log.jsonl` (the tests use `/dev/null`, so that running
  them does not fill the log of real use).

## Self-protection

Removing `.guardrail.json` is how guardrail gets switched off, so that decision
stays with the user: `rm`, `unlink`, `mv`, `git rm`, `git mv` and `find … -delete`
on it are blocked, including through a glob (`.guardrail*`), with different
letter case (on NTFS `.GUARDRAIL.JSON` is the same file), together with the
folder that contains it (`rm -rf project`, `git rm -r .`), or inside a launched
script. Giving it a second name (`ln`, `cp -l`, `cp -s`) is blocked too, and a
write to a path that leads to it through a link counts as a write to it.

Where guardrail is off, it still keeps the rules that protect itself:

| Action | Outcome |
|---|---|
| removing a `.guardrail.json` (any project) | blocked |
| writing a `.guardrail.json` or `~/.guardrail.json` | confirmation |
| writing Claude Code settings, in the home or in a project's `.claude/` | confirmation |
| writing plugin code in `~/.claude/plugins` or `~/.claude/hooks` | blocked |

Otherwise a session opened in any folder could switch guardrail off, or loosen it
with an `allow_commands` in `~/.guardrail.json`, in the projects where it is on.
Any entry named `.guardrail.json` counts as "on", not only a regular file: a link
to `/dev/null` in its place doesn't switch it off. In active projects these rules
come before `allow_commands`, which doesn't exempt them.

**Stated limit**: these are regular expressions over a shell command, and a
variant they don't anticipate can always be found. An interpreter that is not a
shell is out of scope, as for every other rule, except that a `python3 -c` or
`node -e` whose code writes files and names `.guardrail.json` or the settings
asks for confirmation; a
`.guardrail.json` more than two levels below a deleted folder is not searched
for; the hook checks a script before the command runs, so a script written and
launched in the same command is not seen in its final form. These rules protect
against an agent that makes a mistake, not one looking for the gap. The details
per rule are in [services/filesystem-shell-secrets.md](../services/filesystem-shell-secrets.md).

A copy of a project in a temporary folder (`/tmp`, `$TMPDIR`) outside the home —
a `git checkout-index` or `cp -r` into the scratchpad — carries its own
`.guardrail.json`, which switches nothing on: removing the copy is allowed, unless
the session works inside it. The path must be literal: `rm -rf "$T"` stays blocked.
