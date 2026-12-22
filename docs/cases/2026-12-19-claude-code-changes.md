# What changed in Claude Code — 2026-12-19

The question was whether guardrail is still current after the releases of the
autumn. Compared with Claude Code 2.1.353: its changelog, the pages on hooks,
permission modes, tools, skills and plugins of its documentation, and three trial
sessions with a hook that writes down what it receives. Not a log review: no
transcript was replayed.

## 1. The commands of the Monitor tool were not judged

Monitor runs a shell command in the background and gives the agent each line it
prints. The hook is registered with the matcher `*`, and with it such a command
arrives as a call of the tool `Monitor`; only a matcher that names `Bash` gets it
as a Bash call (from 2.1.314). `decide` knew `Bash` and nothing else that runs a
command, so through Monitor everything passed:

```
Monitor: rm -rf "$X"                        → allowed
Monitor: npx skills add <URL>               → allowed
Monitor: while true; do cat .env; …; done   → allowed
Monitor: rm .guardrail.json                 → allowed, also where guardrail is off
```

Found by reading the code, then confirmed by the cases added to
`tests/cases.jsonl`: run against the old hook, those commands were let through. Not
in a log: the log holds only what was stopped, and how many commands went that way
is not known.

**Change** (`SHELL_TOOLS`): a Monitor command is judged with every rule of a Bash
command, project rules included.

With a masking map the hole was also a leak. The lines of a Monitor command are
events, not a tool result: no PostToolUse hook sees them, and they reached the
model in clear. The command now goes through the same runner as a Bash one, which
masks each line as it comes. A WebSocket watch (`ws` in place of `command`) has no
command to wrap, and is denied while a map is active.

Tried in a session in auto mode with the hooks of this change: the read of a
`.pem` through Monitor was blocked, and the lines of a file holding a mapped term
arrived with the placeholder.

**Left as it is**: the PowerShell tool, on by default on Windows. Its commands
are not judged. The rules read the syntax of a POSIX shell (in PowerShell the
backtick is an escape, `Remove-Item` is the `rm`), so it needs rules of its own,
not one more name in the list.

## 2. In auto mode the person answers a confirmation, not the agent

Guardrail said the opposite everywhere: in the README, in `AGENTS.md`, in the
service files, in `/guardrail:log`, and as the conclusion of the review of
2026-12-15 ("the confirmations were granted by the agent"). That came from the
`mode: auto` of the log lines, which says in what mode the session was and not who
answered.

What Claude Code does with the `ask` of a PreToolUse hook in auto mode:

- **Documentation**: it "normally sends the tool call to the permission prompt",
  and the classifier does not decide it. For a call that Claude Code's own checks
  flag too (a protected path, a command that asks to leave the sandbox) the
  classifier can refuse before the prompt appears; if it approves, the prompt still
  comes.
- **Changelog**: 2.1.211, of 2026-07-15, "Fixed auto mode overriding a PreToolUse
  hook's `ask` decision for unsandboxed Bash". Before that release the old sentence
  was true for those commands. Guardrail was born in September.
- **Trial, interactive**: 2.1.353, auto mode, a hook that answers `ask` to
  `echo ask-probe`. The prompt appeared, with the reason of the hook, and the
  command waited.
- **Trial, `claude -p`**: same hook. The command did not run. The one without an
  `ask` did.

**Change**: the sentences, and what `/guardrail:log` concludes from the mode. No
rule changes its outcome. The blocks that had "the agent would grant it" as their
reason were read again, and each has one that holds:

| Block | Why not a confirmation |
|---|---|
| install of an extension not approved | the prompt shows the command, not what the extension contains |
| removal of `.guardrail.json` | it switches off every rule at once |
| a query on production the hook cannot read | the person would have to judge at a glance what the hook could not |

Whether some of them, or some `deny_commands` of a project, should become
confirmations now that a person answers is a decision for whoever owns the rule.

**Not settled**: `bypassPermissions`. The documentation lists what still prompts
in that mode, and the `ask` of a hook is not in the list. Not tried.

**A limit of both outcomes**: a mod (a plugin that hooks Claude Code itself) can
approve a call that a PreToolUse hook blocked or put up for confirmation. Claude
Code prevents it only where its built-in guard loads: with managed settings, a
`managed-mcp.json`, or a Team or Enterprise login.

## 3. What is synced from claude.ai was one skill, and its plugins were invisible

From 2.1.273 Claude Code downloads the plugins turned on for the claude.ai account
when it starts in a terminal, as it does with the account's skills. They land in
`~/.claude/skills/synced/<account>/` and `~/.claude/plugins/synced/<account>/`, and
load with the trust of an installed plugin: skills, agents, hooks, MCP servers.

The inventory read the first level of `~/.claude/skills` and
`installed_plugins.json`. So:

- `synced` was one skill. Beside the skills Claude Code keeps a manifest and the
  time of the last sync, rewritten every time: 13 different fingerprints between
  2026-12-07 and 2026-12-19 on one machine, a notice for each, and no approval that
  could last until the next session.
- The plugins were not there: they have no record in `installed_plugins.json`.
  Four on the same machine (`data`, `design`, `figma`, `cowork-plugin-management`),
  never reported.

**Change** (`_synced`): each synced skill and plugin is an extension of its own,
`<name>@synced`, with the fingerprint of its folder. The files beside them do not
count. A plugin's folder may be called by an id, so the name comes from its
manifest, and only if it is a plain word: it ends up in the agent's context.

The first session after the update reports all of them at once, 19 on that machine.
After that, only what changes. It is a report and not a block: the download passes
through no hook. `/guardrail:scan` says how to turn the sync off.

The layout of those folders is not documented beyond their path. If it changes, the
likely effect is a folder reported with an odd name, not one left out in silence.

## 4. A script too large to be read passed in silence

Found by the CI of this very change. "sourcing nvm is still subject to
deny_commands" had passed on `main` on 2026-12-15 and failed on 2026-12-19, with the
hook of `main` too. Between the two runs GitHub's image went from nvm 0.41.0 to
0.42.0, and `nvm.sh` from 241,473 to 286,963 bytes. The hook left out, without a
word, every script above 262,144.

- **Not only nvm.** The fixture `dangerous.sh`, which asks for a confirmation, passed
  once padded to 300 KiB.
- **A higher limit is not the answer.** Several rules look from every position to the
  end of the text, so their cost grows with the square of the size. A 200 KiB script,
  below the limit, took 16 to 20 seconds on a small machine (2 to 3 on a faster one).
  The hook has 10: past them Claude Code cancels it and the call goes on, so that
  script passed too.

**Change** (`in_time`, `check_unscanned`): a script that is not read to the end, for
its size or because the time is over, asks for a confirmation and says why. The
project's `deny_commands` are still looked for, up to 2 MiB, and still block. An
approval by fingerprint exempts the script, and the init scripts of the version
managers keep counting as approved. A compiled program launched directly is not a
script, as before.

**Effect on the sessions of two machines**: of about 79,000 shell commands, the
scripts over the limit still on disk were launched 8 times, all the same Python file.

**Left as it is**:

- Where guardrail is off nothing asks.
- A large script launched by another script is not reported: the scan of the content
  has always stopped at the scripts the line itself launches (those inside
  `bash -c "…"` came the day after, see
  [2026-12-20](2026-12-20-scripts-that-passed-unread.md), and those launched by another
  script on [2026-12-22](2026-12-22-scripts-launched-by-scripts.md)).
- Windows has no such timer: there the size limit applies, the time limit does not.

## Found on the way

- `tests/test_extensions.py` fails in three points with Python 3.13, before this
  change too: `Path.resolve()` no longer raises on a loop of links, so such a folder
  gets a fingerprint. An install from it stays blocked, as not approved. The CI runs
  3.12.
