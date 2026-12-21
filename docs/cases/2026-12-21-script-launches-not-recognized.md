# Script launches the hook did not recognize — 2026-12-21

Found while measuring the effect of the 2026-12-20 corrections
([2026-12-20](2026-12-20-scripts-that-passed-unread.md)) on the sessions of two
machines. The hook found a launched script with three regexes: an interpreter
(`bash`, `python3`…) or a path starting with `./`, `../` or `~/`, right after the start
of the line or a separator, and a relative path read from the folder the session
stood in. Every other common way of launching the same script went unread, and the
script ran without its commands being judged.

## What passed

With the fixture `dangerous.sh`, which asks for a confirmation, all of these passed:

- after a `cd`: `cd dir && bash x.sh`, `cd dir && ./x.sh` (the path was read from the
  wrong folder, and found nothing);
- behind a launcher or a keyword: `timeout 60 bash x.sh`, `nohup bash x.sh &`,
  `env FOO=1 bash x.sh`, `FOO=1 bash x.sh`, `if …; then bash x.sh; fi`, `! bash x.sh`;
- with the shell by its path, or an option with a value: `/bin/bash x.sh`,
  `bash -o pipefail x.sh` (pipefail was taken for the script);
- by a path without `./`, relative or absolute: `scripts/x.sh`, `/home/…/x.sh`;
- with the script on stdin: `bash < x.sh`, `cat x.sh | bash`.

In the sessions of two machines, about 1,600 launches in projects where guardrail is on
had one of these forms, against about 3,900 that the regexes saw. After a `cd` and a
path without `./` were the most frequent.

## The change

`scripts_by_words`: the line is split into its commands as the shell does (quotes,
escapes and comments respected), and each command is the one `real_command` finds
behind keywords, assignments and launchers, the same function the other rules use.
Then:

- `bash`, `sh`, `zsh`… by any path: the first operand after the options, those with a
  value included (`-o pipefail`, `-euo pipefail`); with none, or with `-s`, the file on
  stdin (`< x.sh`, `cat x.sh |`). `-c` and `-n` run no script, as before.
- `python`, `node`, `php`, `perl`, `ruby`: the first operand, skipping the options with a
  value; none with `-c`, `-m`, `-e` and the syntax checks.
- `source` and `.`: the operand, with the exemption of the version managers' init
  scripts.
- any other command written as a path: that path.

A relative path is read from where the line's `cd`s and `pushd`s lead, not those inside
parentheses that have closed by then. The regexes still run as before: this only adds
scripts.

**Left out on purpose**:

- a path or a folder the line does not spell out (`./$S`, `cd "$DIR"`): it is not
  guessed;
- a program under `/usr`, `/bin`, `/sbin`, `/lib…`, `/snap`, `/nix/store`: it is the
  machine's, like the commands PATH finds by name, which are not read either;
- the text of a launched script: there the words are not read, only the regexes, as
  before. Reading them costs about half a second every 128 KiB of the time the hook
  has, and a relative path in a script is relative to a folder the hook does not know;
- launchers that are not on the line as a command: `make`, `npm run`, `uv run`,
  `find -exec`.

## Found on the way

In `check_scripts` the first script that asked for a confirmation answered for the whole
line: `bash a.sh; bash b.sh` asked for `a.sh`, and the `deny_commands` in `b.sh` were
never looked for. Now a confirmation waits for the scripts that follow, and a block wins.

## Effect on the sessions of two machines

79,744 shell commands of two machines, judged with the hook of 2026-12-20 and with
this one. 278 change, all from passing to a confirmation (248) or to a block (30): no
command that asked or was blocked passes now. Most come from a few scripts launched
again and again: the three most frequent make up more than half, and they are what an
approval by fingerprint (`/guardrail:approve`) is for.

The 30 blocks come from one project, whose `deny_commands` rule names a script that
two Python programs only print, in a hint at the start of a line. The program does not
run it, but the rule cannot tell: the same limit as the usage text of 2026-10-05, for
a string that is not a docstring. The rule, not the reading, decides there.

The first replay also showed two false positives, corrected before this change: the
Python of a `python3 - <<EOF` read as shell, where `open("data/x.json")` made the JSON
a script, and the words after `diff <(…)` read as a new command.

Cost of the reading on those commands: at most 11 ms on the slower machine.
