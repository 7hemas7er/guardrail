# Log review — 2026-12-01

The log and the sessions of the two development machines, three weeks after the
review of 2026-11-08. Hook 0.11.9 installed on the first machine; on the second
(`spark`) guardrail is not installed, and its log holds only the lines of a
`tests/run.py` run.

The log alone was not enough: it records only what was stopped, and on spark
nothing is. So every tool call in the transcripts (`~/.claude/projects`) since
2026-11-08 was replayed through `guard.decide()`, in memory and without
writing the log: about 10,600 calls on the first machine, with each project's
`.guardrail.json`; 53,572 on spark, with the default configuration, which is
what installing guardrail there as it is would give.

| | first machine, 0.11.9 | first machine, this change | spark, 0.11.9 | spark, this change |
|---|---|---|---|---|
| deny | 9 | 8 | 126 | 73 * |
| ask | 167 | 154 | 1,664 | 1,474 * |

The ask column grows by the new rule (section 1) and shrinks by the rest.
\* Measured before the fixes of section 6, which only stop more: spark was not
reachable for the last run.

## 1. A recursive `rm` on a literal path outside the project asked nothing

```
ssh 192.168.0.27 'rm -rf /home/u/repos/other-project/models/…'     (from another project's session)
rm -rf /home/u/atlas-wt/legal/frontend/dist
cd /home/u/repos/other-fix/frontend && rm -rf .next
```

`check_rm` stops the targets nobody can read (`$X`, `~`, a root, a glob); a
path written out in full passed whatever it named. `rm -rf /home/u/Documents`
and `rm -rf ../other-repo/storage` asked nothing, while a `Write` to the same
places asked: of the two, the deletion is the one that cannot be undone. Seen
once on the first machine and 21 times on spark.

**Change** (`check_rm_outside_project`): a recursive `rm` on a literal path
outside the project, the temporary folders and the worktrees of the same
repository asks for confirmation. Relative paths are read from where the `cd`s
of the line lead; a `cd` to a place the line does not say leaves them alone.
It also reads the strings passed to `ssh`/`bash -c`. It runs last, so that a
block elsewhere on the line still answers first.

## 2. Worktrees of the same repository were "outside the project"

On spark, 1,136 of the 1,664 confirmations were "write outside the project",
and nearly all of them were edits in a `git worktree` of the project itself:
`~/atlas-wt/review`, `~/repos/atlas-fix`. The project is the git root of the
working directory, and a linked worktree has its own root.

**Change** (`same_repository`): a path in a working tree that belongs to the
same repository as the project counts as the project, for `Write`/`Edit` and
for the rule of section 1. Both sides must agree: the `.git` file of the
worktree names its directory under `<repository>/worktrees/`, and that
directory names the worktree back in `gitdir`. A `.git` file dropped in a
folder to point at the project is not enough (`tests/test_activation.py`).

The replay cannot show the whole effect: most of those worktrees were removed
after their merge, and a path that no longer exists cannot be recognized.
Of the 1,136, 223 point at worktrees that still exist and no longer ask; about
650 point at removed `atlas-*` worktrees. 131 are writes into
`centrocinofilo-privacy`, a separate repository, and still ask.

## 3. Cleanups of the session's temporary folder, again

On spark 79 of 98 `rm` blocks were cleanups in the scratchpad or in a folder
just made by `mktemp`. Five shapes:

```
W=$SCRATCH/trees; python3 watch.py $W/local 4 2000; rm -rf $W/local   (1)
R=$SCRATCH/rese; rm -rf $R/before; source ~/opt/env.sh && flutter test    (2)
S=$SCRATCH; F=$S/final; rm -rf $F                                         (3)
S=$SCRATCH; for n in 1 2; do rm -rf $S/tree$n; done                       (4)
T=$(mktemp -d) && unzip -q app.ipa -d $T; …; rm -rf $T                    (5)
```

1. `local` in a path was read as the builtin `local`, its next word as a
   variable name, and the whole command became opaque. `NAMING_BUILTIN` now
   wants the builtin as a word of its own.
2. A `source` or `eval` anywhere made every alias opaque. It now counts by
   position (`TempNames`): what runs after the rm cannot change what it
   deleted, and an alias set to a literal path after the source holds that
   path. With a loop, a function or a trap in the line the order of the words
   says nothing, and the old rule stays. `$TMPDIR` itself is never set on the
   line, so a source before the rm still taints it.
3. A variable built on an alias with a literal suffix is an alias.
4. A loop over plain words written on the line is replaced by one of its
   words: none of them can leave the folder.
5. A variable set once to `$(mktemp …)`, without expansions in its arguments,
   and deleted as it is (`$T`, `"$T"`): what the command has just made. Empty
   if mktemp failed, and `rm -rf` of nothing removes nothing. `$T/sub` stays a
   block: with T empty it is `/sub`. RULES-CORE rule 2 names the exception.

On spark the `rm` blocks go from 98 to 55. Of those left, 12 have a `source`
inside a loop or a subshell (`for n in a b; do (source $S/env-$n; rm -rf
$S/run-$n …)`), 10 a glob after the first component (`$S/jest_main.*`), and
the rest are paths under `~` or variables the line does not set: blocks as
designed.

Also: `find … -delete` is allowed when every start point is a temporary path,
nothing follows links (`-L`, `-H`, `-follow`), nothing writes a file
(`-fprint`, `-fls`) and the only `-exec` is `rm` on the found files
(`-exec rm -rf {} +`). And `check_rm` no
longer re-reads from outside a single-quoted string already judged as a
command of its own (`ssh mac 'T=$(mktemp -d) …; rm -rf $T'` was denied for
`$T'`, closing quote included). And the remote command of `ssh` stops at a
local redirection: `ssh mac '…' 2>&1` gave rm an operand `2`.

## 4. The pattern of a grep cut in pieces

```
grep -nE 'curl|sudo|chmod|rm -' demo.sh          → ask (sudo)
grep -nE 'mv -f|find .*-delete' demo.sh          → deny (find -delete)
grep -n "PATCH\|cp .env" .github/workflows/ci.yml → ask (write to .env)
grep -n "x|python3 scripts/check" .claude/skills/quality-gate/SKILL.md → ask
```

Several rules split the line at every `|`, quotes or not, and the pieces of
the pattern landed in command position. 6 on the first machine, while
auditing a demo script and a CI file.

**Change** (`quiet_quoted_arguments`): in the quoted arguments of a grep in
command position, the shell punctuation becomes `_` before the rules read the
line. Only where the scanner reads the whole line (no `$'…'`, `$(`, backtick,
comment or heredoc), and never inside double quotes that carry `$` or a
backtick. For the reads of secrets the script of sed is kept whole too.

It works both ways: with the pattern no longer cut, the file operands that
follow it are seen. `grep -E "^H2C_IMAP_…" .env | sed …`, which printed values
of a `.env`, and `grep -lE "…|…" .mcp.json ~/.claude.json` were let through by
0.11.9 and are now denied.

## 5. Smaller ones

- `.key` in `HEALERS.key`, `inv.key`, `Object.keys(`, `page.keyboard`: an
  identifier, not a key file (8 on spark, 7 confirmations on the first
  machine through a node script). The key extensions now end the name.
- `grep -n REDIS_HOST .env.example .env.*.example`: a glob of templates. The
  suffix chain of `.env` accepts `*` and `?`; `.env*` and `.env.*` stay secrets.
- `printf 'ls -la www\n' | bash leggi.sh`: an sftp batch fed to a script, denied
  six times as code built on the fly. With a script operand, stdin is the
  script's data; `| bash`, `| bash -s`, `| sh -` stay blocked.
- `SELECT pg_cancel_backend(…)` on a production MCP server was told to remove
  comments and dollar-quotes it did not have. It is now denied naming the
  function.

## 6. What the review of this change found

An independent review replayed old and new hook on its own candidates. It found
regressions in the first version of this change, all fixed before release and
pinned in `tests/cases.jsonl` (`review 2026-12-01: …`):

- `… | bash 2>&1`, `| bash -o pipefail`, `| bash +x`, `| bash /dev/stdin`,
  `| bash <(cat)`: read as "a script operand". Options with a value are now
  skipped, a redirection or an expansion counts as code, and a path that leads
  to `/dev` or `/proc` is stdin.
- `find $TMPDIR/x $HOME -delete`, `find $TMPDIR/x -exec rm -rf $HOME \;`: only
  the first root was checked and `-exec` was not read. Now every root, and
  `-exec` only as `rm` on `{}`.
- `B=$A/\.\.` (an escaped `..`), `T[0]=/etc` (an array element),
  `B=$A/y rm -rf $B` (an assignment in front of a command, which does not set
  what the command expands): the alias was trusted. A backslash after the temp
  root is not literal, `X[i]=` counts as an assignment of X, and only an
  assignment followed by a separator makes an alias. The last two holes were
  already in 0.11.9 for direct aliases (`S=$TMPDIR/x rm -rf $S`).
- `server.key2`, `deploy.keys`, `prod.keystore`: the first version of the
  `.key` exception let them through. It now names the two identifiers seen,
  `.keys(` and `.keyboard`.
- `node -e` code that "only reads" a plugin log: whether code writes is read
  from a list of call names, and an alias (`r=os.remove; r(x)`) defeats it.
  That exception is dropped: the one-liner of 2026-12-01 stays denied, and
  `wc`, `jq` or a script file read the log without it.
- From a worktree, `main/.git/hooks/pre-commit` counted as the project. Paths
  inside a `.git` directory never count as a worktree's files, and a worktree
  cannot be the home, contain it, or contain the project.

Left as it is: a worktree can be declared by hand (a `.git` file and two files
in `<repository>/worktrees/`). Writing that `.git` file outside the project
asks for confirmation, and the hook protects from an agent that makes a
mistake, not from one looking for the hole.

## 7. The log

- 2,526 of the 3,660 lines on the first machine, and all 4,112 on spark, were
  `session: "test"`: `tests/run.py` run outside the sandbox writes into the
  real log, and `/guardrail:log` reads the last 200 lines. The hook now honours
  `GUARDRAIL_LOG`, and every test runner sets it to `/dev/null`.
- Every line now carries `mode`, the permission mode. On 2026-11-09 an
  `az containerapp update … -n app-prod` got its confirmation and ran a
  minute later in a session in auto mode: the log could not say who answered.
  `/guardrail:log` now flags the confirmations given in auto mode.

## Left as it is

- The `ask_commands` of one project match `scripts/deploy/aca/promote-to-production\.sh`
  anywhere in the line, so `grep`/`sed -n` on the script ask (15 times). The
  fix belongs in that project's `.guardrail.json`: anchor the pattern to
  command position, as its other entries already are.
- `rm -rf $S/jest_main.*` with S an alias of the scratchpad stays a block: a
  glob after the first component is not literal (security review 2026-11-08).
- `sudo` inside `ssh host '…'` asks (about 180 on spark, mostly on hosts the
  user administers): working as designed.
