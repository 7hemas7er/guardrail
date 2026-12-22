# Log review — 2026-12-15

The log and the sessions of the two development machines, two weeks after the
review of 2026-12-01. On the first machine the hook is the working tree of this
repository (0.13.2 plus two commits). On the second (`spark`) guardrail was
installed on 2026-12-03 and is active in the projects that have a
`.guardrail.json`; its clone is still at
0.13.0 with three local commits, so it runs without 0.13.1 and 0.13.2.

Method as on 2026-12-01: every tool call in the transcripts
(`~/.claude/projects`) from 2026-12-01 to 2026-12-15 03:30 UTC replayed through
`guard.decide()`, in memory and without writing the log, with each project's
`.guardrail.json`: 7,549 calls on the first machine, 25,140 on spark. The same
calls were then replayed with this change, and every call whose outcome differs
was read.

| | first machine, before | first machine, this change | spark, before | spark, this change |
|---|---|---|---|---|
| deny | 26 | 24 | 36 | 33 |
| ask | 364 | 347 | 397 | 397 |

No call of the two weeks gets a stricter outcome, except one that passed by
accident (section 1). The real logs of the period hold 253 events on the first
machine (24 deny, 229 ask) and 275 on spark (31 deny, 244 ask). All but two
carry `mode: auto`: the confirmations were granted by the agent.
*Correction, 2026-12-19: this was inferred from the mode, and it is wrong. In auto
mode a confirmation goes to the person, see
[2026-12-19](2026-12-19-claude-code-changes.md). The log does not say how each one
ended. The same holds for the security audit skill, further down.*

## 1. A keyword or a launcher in front of the command hid it

```
for f in 1; do rm .guardrail.json; done            → allowed
if true; then cp x .claude/hooks/y; fi             → allowed
true && { rm .guardrail.json; }                    → allowed
nice rm .guardrail.json      exec rm .guardrail.json   → allowed
sudo -n rm .guardrail.json                         → asked about sudo only
stdbuf -oL tee .claude/settings.json               → allowed
```

Not from the log: found while fixing the false positive below, and known since
the experiment of 2026-10-05, where it was left to a larger rewrite (PR #3) that
was never merged. The checks on the files that govern guardrail read the command
of a segment from its first word, and `do`, `then`, `{`, `nice` or `exec` is not
`rm`. `sudo -n` shared one list of "options with a value" with `xargs -n`, so `rm`
was taken for the value of `-n`.

The same reading gave the false positive that led here. In

```
for f in a.cfg b.cfg; do grep -nE 'psk=|password=|auth.key.1.value=' $f | sed …; done
```

the command of the segment was `do`, every word after it a file, and the pattern
of the grep the key file `_auth.key`: denied as the read of a secret, on
2026-12-12, in an audit that was redacting the values it listed.

**Change** (`without_prefixes`, `LAUNCHERS`): the command of a segment is read
after the keywords (`if then elif else while until do ! { }`), the assignments
and the launchers, each launcher with its own options: `sudo`, `doas`, `command`,
`builtin`, `env` (with the line of `-S`), `exec`, `nohup`, `setsid`, `time`,
`timeout`, `nice`, `ionice`, `stdbuf`, `flock`, `unshare`, `xargs`, `watch`,
`busybox`, `chroot`. The table is the one written for PR #3. `command -v rm`
prints and launches nothing. It is a list: a launcher missing from it still
hides what follows.

One call of the two weeks changes because of this, on spark:
`for d in …; do python3 hooks/extensions.py fingerprint ~/.claude/plugins/cache/$d; done`
passed because `do` was the command, and is now denied like the same line without
the loop. The form that passes is the one `/guardrail:scan` gives: one folder, with
`python3 -I` and the absolute path of the script, as the first command.

## 2. Project rules read the text of a grep pattern

```
ps -eo args | grep -E "build-and-push|git (rebase|push)" | grep -v grep    → ask, 9 times
grep -n -E "…|/promote|/deploy-prod|if:" .github/workflows/promote-to-production.yml → deny
sed -n 1,140p scripts/worktree.sh | grep -n "ln -s\|env\|cp \|git worktree\|fetch"   → ask
grep -n "…\|az containerapp update" promote-to-production.yml              → ask
```

19 of the 166 hits of `deny_commands` and `ask_commands` in the two weeks (18 of
127 on the first machine, 1 of 39 on spark) were the pattern of a grep: waiting
for a build, auditing a workflow, reading a script. The built-in rules stopped
being cut by such a pattern on 2026-12-01; the project rules still read it as it
is written, and a rule cannot avoid it by itself: anchored at the command
position it still meets `\|git worktree`, and not anchored it meets everything.

**Change** (`project_rules_text`): `deny_commands` and `ask_commands` are matched
against the line without the quoted pattern of a grep in command position: the
value of `-e` or `--regexp`, or the first operand when the pattern comes from
neither `-e` nor `-f`. Only for `grep`, `egrep` and `fgrep` written plainly, on a
line the scanner reads whole (no `$(`, backtick, `$'…'`, comment or heredoc),
never inside double quotes that carry `$`, and not on a line that could redefine
grep (`alias`, `function`, `f()`, `PATH=`, `source`, `eval`, `hash`, `enable`).
The files a grep opens are still read, quoted or not:
`grep -n x "scripts/deploy/promote-to-production.sh"` matches a rule on that
script as before. `allow_commands` keeps reading the line as written.

## 3. Secrets: templates and public keys

- `grep -rn "ASSISTANT_" .env*.example azure-app-settings*.json`: denied twice
  as a read of `.env`. The glob accepted on 2026-11-22 was `.env.*.example`; the
  one right after the name names templates only too. `.env*`, `.env.*` and
  `.env*example` stay secrets.
- `cat ~/.ssh/id_ed25519.pub`: denied three times on spark while a new machine
  was being given access (2026-12-07 and 2026-12-08), as a read of
  `id_ed25519`. The public half is made to be handed out. `id_ed25519`,
  `id_ed25519*`, `id_ed25519.pu?` and `id_ed25519.pubkey` stay secrets.

## 4. Extension installs

- `npx -y skills add --help`: denied as an install with no source, while the
  agent was reading the options of the installer that `/guardrail:scan` was about
  to use (2026-12-05). With `--help` and no source at all, nothing is installed.
  With a source the line stays an install.
- On 2026-12-07 an agent on spark tried to install guardrail on a third machine
  through ssh. The first answer was "… together with other commands … Run the
  install alone". It did: `ssh host 'claude plugin marketplace add ~/repos/guardrail'`,
  then `ssh host 'claude plugin install …'`, and got the same words both times.
  The block is right: the folder the hook fingerprints is this machine's, and the
  install would read another machine's. The message was wrong. An install inside
  a string passed to another shell now says so, and that on another machine it is
  the user who installs.

## 5. Time

`php -l app/Http/Controllers/DotazioniController.php` took 2.0 s of the 10 s the
hook has: the file (186 KB) is read as a launched script, and the checks on
protected files, removals, links and secrets each tokenized the same 29,000
segments with shlex. 38 calls of the two weeks on the first machine took more
than 1.5 s under load. `shell_tokens` now remembers what it has split: the same
call takes 1.2 s, and none of the calls measured takes more than that.

## 6. What the comparison of old and new hook found

Besides the replay, the two hooks were run on 11,938 generated lines: 72 things
that can stand in front of a command, 25 ways to wrap it (`do … done`,
`then … fi`, `{ …; }`, `( … )`, `$(…)`, `bash -c '…'`, `ssh host '…'`) and 70
commands the hook judges. 2,197 lines get a stricter outcome. 707 get a looser
one, and all of them are a quoted grep pattern read as text, a `.env*.example`
template or a `command -v`. Three points changed the first version:

- `watch grep 'a; scripts/deploy/promote-to-production.sh' f`: with `watch`
  among the launchers the grep behind it was read as a plain grep, and its quoted
  pattern as text. `watch` hands its words to `sh -c`: what is quoted runs.
  Behind `watch` nothing is taken for an inert pattern.
- `( grep 'psk=|auth.key.1.value=' $f )`: denied before this change and after its
  first version. The cut of the line does not split at a bare parenthesis, so
  `(` stood as the command. It is read as a keyword.
- `command -p cat .env` and `sudo -n cat .env` passed (the second with a
  confirmation about sudo): `cat` was taken for the value of the option. They
  are denied as the read of a secret, like `cat .env`.

## 7. What the security review of the commit found

An automated review of the commit raised three points, and six more passes on
the fixes seventeen more. All fixed before release and pinned in `tests/cases.jsonl`
(`commit review 2026-12-15: …`):

- The first version hid from the project rules everything a grep had between
  quotes, files included. A rule may forbid reading a file, and
  `grep . "secrets/prod.yaml"` prints it. Only the pattern is hidden now
  (`grep_pattern_words`); a quoted file, the value of `-f`, of `--include` and a
  quoted redirection target stay in view.
- `env -iS 'rm .guardrail.json'`: the option that carries a command line was
  recognized only as a word of its own, not inside a cluster of options.
- `echo acme/skills | xargs npx skills add --help`,
  `npx skills add --help $(cat src.txt)`: the line shows no source, and the
  installer may still get one. `--help` without a source counts as the usage text
  only for the first command of the line, with nothing in front of it and no
  expansion anywhere on the line.
- `grep --fil "secrets/prod.yaml" notes.txt`: grep takes any unambiguous beginning
  of a long option, so `--fil` is `--file` and the next word a file, which the
  reading took for the pattern. A long option that is not a full known name, or
  quotes inside an option, and nothing of that grep is hidden.
- `grep <"secrets/prod.yaml" .`: a redirection with its target attached was the
  first operand, that is the pattern. Redirections are not operands.
- `npx skills add --help 2>&1 acme/skills`: the cut of the line at `&` left the
  source in a second piece. The words are read from the line without its
  descriptor duplications, and `>&`, `&>` and `>|` refuse the exception.
- `env -S '-u X rm .guardrail.json'`: the line of `-S` is more arguments of env,
  options included, not a command. `flock -c` keeps carrying a command.
- `env -S '-i watch' grep 'a; rm -rf x' f`: the `watch` was inside the line of
  `-S`, and the check for it read the words as written. A grep keeps its pattern
  as text only when it is launched as written: no `watch` in front of it, in
  whatever form, and no command line unpacked by `env -S` or `flock -c`
  (`real_command`).
- `grep x<"secrets/prod.yaml"`: a redirection glued inside a word is two things
  to the shell and was one word here, the pattern. With an unquoted `<` or `>`
  inside a word nothing of that grep is hidden.
- The words in front of a grep are read here as written and by the shell
  without their quotes: `env -"S" 'watch' grep …`, `env --split-s=watch grep …`
  (launchers take any unambiguous beginning of a long option),
  `flock 2>/dev/null /tmp/l grep …`. A grep is read as written only behind plain
  words, with no long option the table does not know.
- `grep {'a',"secrets/prod.yaml"}` is a pattern and a file to the shell, and
  `grep 'x' $o f` has whatever `$o` holds among its options. With an unquoted `{`
  or `$` among the arguments nothing of that grep is hidden.
- `xargs --max-lines rm .guardrail.json`: `--max-lines` and `--eof` take a value
  only attached with `=`, and `rm` was taken for it.
- `env -Z watch grep …`: an unknown short option was skipped as one without a
  value. Every launcher now lists the options known to take none, and any other,
  short or long, makes the reading unsure. `env -a` and `unshare -w`/`-R` take a
  value.
- `watch >&FOO=1 grep 'a; rm -rf x' f`: the scanner cuts at the `&` of `>&`, and
  the piece that followed read `FOO=1 grep …`. A piece that starts with the
  target of `>&`, `<&` or `>|` is not a command, also with a line continuation
  between the two characters.
- `watch <(true) grep 'a; rm -rf x' f`: the words after the `)` of a process
  substitution belong to the command before it. On a line with `<(` or `>(`
  nothing is quieted, also with a line continuation between the two characters
  (the same for `$(` and `<<`).

The last passes all came from one choice of this change: reading a grep behind a
launcher as a grep. Where that reading is not sure, the answer is now the one of
before: nothing is quieted and nothing is hidden.

## What the replay shows that is not a change

- **Worktrees removed after their merge.** 77 of the confirmations on the first
  machine are writes in `~/repos/worktrees/issue-*`: those folders no longer
  exist, so the replay cannot recognize them as worktrees of the project. In the
  real log they did not ask.
- **The work area of the security audit skill.** 72 confirmations (22 on the
  first machine, 50 on spark) are writes in `~/security-audit-skill/<project>/`,
  where that skill keeps its runs. Outside the project, as rule 5 says, and
  every one granted by the agent in auto mode.
- **A script that reads its own `.env`.** `./scripts/unifi-api.sh` asked 30 times
  over four days in one project, because the script loads its credentials.
  Nobody approved it in between: `/guardrail:approve` is the answer.

## Left as it is

- **The names of the variables of a `.env`.** `cut -d= -f1 .env`,
  `grep -o "^[A-Z_]*=" .env.testing`, `sed 's/=.*/=…/' .env`, `grep -c "" .env`:
  six denials in four projects on both machines, each from an agent trying to
  learn which variables are set without printing a value. Not all of those forms
  are safe (a value on several lines has lines without `=`, and `cut` prints
  them whole), and rule 4 says a `.env` is not read. Whether guardrail should
  offer one safe way to list the names is a decision on rule 4, not a false
  positive.
- **`rm` on a path written with `~`.** `rm ~/data/risorse/risorse.json`,
  `ssh host 'rm -r ~/regia/bin/__pycache__'`: four denials on spark. The same
  paths written in full (`/home/u/data/…`) pass, or ask if recursive. Making the
  two agree means choosing which of the two answers is right.
- **Commands quoted inside code.** `python3 - <<'EOF'` with a test list that
  holds `git push --force` as a string, a `printf` that writes a comment with
  `sudo rm` in it: eight denials, most of them while writing tests for a hook. The
  body of code that launches processes stays analysed. `docs/development.md`
  says how to write such files.
- **`echo '{}' | bash hooks/run-python.sh …`** after `bash -n hooks/run-python.sh`
  on the same line: stdin counts as code because the script was named earlier on
  the line. Once, in this repository.
- `sudo` (137 confirmations on spark) and `git branch -D` (51 on the two
  machines, after a merged pull request): working as designed.

## Found on the way

- **The clone on spark has diverged.** Its `main` holds three commits of
  2026-12-06 that solve again, locally, what 0.13.1 had solved on 2026-12-03
  (the `.in_use` session markers in a plugin's fingerprint), and it is ten
  commits behind. Since the hook there is that working tree, spark runs without
  the fixes of 0.13.1 and 0.13.2.
- **`__pycache__` is outside the fingerprint of an extension.** It is skipped as
  "what a run leaves behind", in a source as in an installed copy. Bytecode
  shipped there by a source is not part of what the scan shows or of what the
  approval covers. Not changed here: this repository's own folder has a
  `hooks/__pycache__` after every run, and counting it would make its fingerprint
  change by itself.
