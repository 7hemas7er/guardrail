# Commands the rules did not see — 2026-12-22

PR #3 (October) rewrote how the hook reads a shell line, was merged, and was reverted
after a security review. Its 108 test cases, run against 0.13.4, showed that 60 of them
still got a weaker answer than they should.

## What passed

`rm -rf "$X"` was denied. These were not:

- `if rm -rf "$X"; then …`, `! rm -rf "$X"`, `case … in clean) rm -rf "$X" ;; esac`;
- behind `nice`, `ionice`, `flock`, `command -p`, `env -i`, `env -S '…'`, `FOO="a b"`,
  `D=$(…)`, `2>/dev/null`;
- `/bin/rm`, `\rm`, `'rm'`;
- `nohup sudo …`, `doas …`, `sudo` at the start of the second line of a command;
- `find ~ … -delete` after `then` or on a second line, `find … -execdir rm`,
  `find … -exec sh -c 'rm -rf "$1"'`;
- `bash -euo pipefail -c '…'`, `D=$(date); ssh host '…'`, `out="$(ssh host '…')"`,
  `ssh host "rm -rf \$HOME/x"`: the string for the shell was not found, or was read with
  the backslash.

The rules found a command with regular expressions that list what may stand before it.
Every word missing from a list was a hole, and each rule had its own list.

## The change

PR #3 replaced the lists with one reader. This adds a second reading instead, and
leaves the first where it was:

- `shell_commands` splits a line into its commands the way the shell does.
- `unwrapped` rewrites the line with each command written plainly, using `real_command`,
  which already knew keywords, assignments and launchers.
- `check_shell_line` judges both. The second reading can only add a confirmation or a
  block: a mistake in it costs a false alarm, not a hole that was not there.
- `shell_strings` finds the strings for a shell from the same reader, next to the older way.

**A block wins.** Within one line the first confirmation used to answer for the rest:
`rm "$F"; git push --force` asked about the rm, and a yes let the push through. The
same held between two strings (`ssh a '…'; ssh b '…'`) and between two deletions. Now the
confirmation waits for every check (`Verdicts`). 2026-12-21 had fixed this for scripts only.

**Fewer false alarms about `sudo`.** `(sudo, by hand)` in a message and `sudo = "…"` in a
Python file asked at every run of the program that held them.

## What the reviews found

Two rounds of independent review, each finding reproduced by a second reader before it was
accepted. The first round, on the first draft, found 45: among them one case where a check had
become *weaker*, a rewriting that ate the characters after it and lost the very command it
was meant to show, an apostrophe in a commit message that switched the second reading off for
the rest of the line, and several new false alarms (commit messages, `xargs bash -c`,
`SUDO=/usr/bin/sudo`, `sed 'a\'`). Each became a case in `tests/cases.jsonl`.

The second round, on the rewritten code, found nothing that had become weaker. It found 10
smaller things, corrected too: a stray `)` in a `case` branch that hid what came before it,
a word split by a line continuation (`r\\` newline `m`), the cleanup of a temporary folder in
a `trap`, which would have been denied, a `find … -delete` quoted at the start of a line in a
commit message, and time that grew with the square of the length of a line.

## Effect on past sessions

About 36,200 commands of one machine, judged as if guardrail were on everywhere: 39 that
passed now ask, 8 that asked are denied, 37 that asked pass (all of them the `(sudo, by
hand)` of one program). One that was denied passes, and rightly: the cleanup of a
`$(mktemp -d)` made over ssh in the same string. The hook takes no longer than before on
average. A script of 127 KiB went from 1.9 to 5 seconds on the slower machine, within the 7 it has.

Of the 95,000 commands the reviewers wrote or generated, 55 are judged more weakly than by
0.13.4. In 50 `sudo` is only a word (prose, a variable, a `case` pattern, random text), and 5
are that same cleanup over ssh.

## Still not seen

- in a `trap`, a deletion whose targets are all variables of the script;
- `su -c '…'`, `docker exec c sh -c '…'`, `kubectl exec`, and rarer launchers (`strace`,
  `systemd-run`, `sshpass`);
- a command whose name is in a variable (`$RM -rf …`);
- `… | xargs rm -rf`, which asks nothing while the same `find … -exec rm` asks;
- a deletion outside the project after a bare `cd`, with a brace expansion, or with a
  variable at the end of the path;
- 7 of the 108 cases of PR #3, all contrived: heredocs whose receiver is hidden by a `;`
  inside `${…}`, the stdin of a program that is not a shell, more than 12 nested `$(…)`.
