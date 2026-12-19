# What changed in Claude Code — 2026-12-19

The question was whether guardrail is still current after the releases of the
autumn. Compared with Claude Code 2.1.353: its changelog, the pages on hooks,
permission modes, tools, skills and plugins of its documentation, and four trial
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

Found by reading, not in a log: the log holds only what was stopped. How many
commands went that way is not known.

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
