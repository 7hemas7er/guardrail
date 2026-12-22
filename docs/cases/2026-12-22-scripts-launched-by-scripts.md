# Scripts launched by another script — 2026-12-22

Found by the review of the memory of the confirmations
([same day](2026-12-22-questions-always-answered-yes.md)), as something seen in passing.

`bash b.sh`, with a `git push --force` inside, asked. `bash a.sh`, whose only line is
`bash b.sh`, passed. The hook read the scripts named on the command line, and stopped
there. The same held for the project's `deny_commands`: a forbidden command passed if it
was two scripts away. Only the protection of guardrail's own files looked at every level.

It is an honest mistake, not a disguise: most deploy scripts call others.

## The change

The scripts that a shell script launches are read and judged like the first one, at every
level (`scripts_launched_by`, called by `check_scripts`): also behind `if`, `sudo`,
`timeout`, in `bash -c "…"`, with `find -exec`, and with `source`. The confirmation names
the file that holds the command and how one gets there: "the script lib/clean.sh, launched
by deploy.sh > build.sh, contains …". An approval in `allow_scripts` covers the content
it was given for, so an approved script that launches another one does not approve it.

A script seldom writes out where it launches from: `"$(dirname "$0")/b.sh"`,
`"$HERE/b.sh"`, `"${0%/*}/b.sh"`, `cd "$ROOT"`. The folder is not computed. The path is
looked for where the `cd`s lead, in the folder of the session, in the script's own and in
those above it up to the project, and the first file found is the one.

## What the review found in the first draft

Two reviewers, one looking for what still passed and one for needless questions:

- After `cd "$(dirname "$0")"` a file with the same name in the folder of the session was
  read in the place of the one beside the script. It hid a dangerous one, and asked about a
  harmless one.
- `${0%/*}`, `bash -c "…"` and `find -exec` were not followed.
- Twelve scripts of 200 KB in a chain took 12.5 s, and Claude Code cancels the hook at 10.
  Now the time is one for all of them, and at most 100 are read. What is left over asks.
- `. /lib/lsb/init-functions` asked about the `rm` of a Debian library. What is installed with
  the machine (`/usr`, `/lib`, `/etc`) is not read when a script launches it.

## Effect

- 1,265 shell scripts of the projects of one machine, as if launched one by one: 60 passed
  and now ask. They are four scripts, in the copies of one project: each launches another
  with a `rm -rf` on a variable.
- 3,958 past commands that name a script: no answer changes.

## Limits

- The functions of a library that is sourced are judged even if nobody calls them.
- Not followed: `$CMD` with the script in the variable, `bash < b.sh`, `npm run`, `make`, and
  the scripts launched by a Python, Node or PHP program.
- A script that cannot be read is skipped, as when it is named on the line.
