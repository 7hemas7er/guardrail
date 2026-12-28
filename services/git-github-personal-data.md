# Git, GitHub and personal data

## Git and GitHub

- **Commits**: Conventional Commits with scope, description in English; one
  commit per logical unit; never `git add -A` or `git add .`, always explicit
  files. The prefix ends up in the changelog users read.
- **Never rewrite shared history**: no `push --force` on `main` or on other
  people's branches. `--force-with-lease` only on a personal branch, with
  confirmation. `main` without branch protection is one more reason, not one
  less.
- **Do not discard other people's work**: `git reset --hard`,
  `git checkout -- .`, `git clean -f` delete uncommitted changes that may not
  be yours (shared worktrees, parallel sessions). First `git status`, then ask.
  The hook looks too, for `reset --hard` and `branch -D`, and asks only when
  something would be lost: no question means that git found nothing, not that
  looking is no longer needed.
- **`git clean -x` never**: it also removes ignored files, that is `.env` and
  the local credentials.
- **Secrets in git**: no non-`.example` `.env`, no SQL dump, no token in
  tracked files. If you find one already committed, deleting it is not enough:
  report that it must be rotated.
- **GitHub**: the right repo is the organization's, not stale personal forks.
  Check that issues and PRs exist before commenting or closing. Closing an
  issue is an action towards people: only with verification done and described
  in the comment.
- **Attribution**: the agent's commits carry the attribution lines the session
  prescribes, without inventing them or hardcoding them in skills and scripts.

## Personal data (GDPR)

Many projects handle personal records, GPS positions, health data, data of
minors. These rules apply regardless of the repo.

- **Minimization**: use only the fields the task requires. A `SELECT *` on a
  table of people in chat is already a leak.
- **Never real data in tests, fixtures, examples, logs, issues, PR comments.**
  For examples, use made-up data, or an anonymization seeder and a
  production-to-dev clone script that anonymizes in transit.
- **GPS and tracking**: a person's position is read only with their valid
  consent and every read is audited. An administrator does not turn on a
  person's tracking. If a feature would allow it, it is a bug to report, not
  to use.
- **Audit**: on sensitive models every new field must be classified: excluded
  from the log (noise) or redacted (confidential). In 2026-07 an audit trait
  ended up writing confidential fields to the log, because nobody had done it.
- **Retention**: data has an expiry. Do not copy it out of the system that
  enforces it (exports, spreadsheets, chat).
- **In transcripts**: what you print in chat stays on disk. Names, tax codes,
  phone numbers, coordinates: do not print them unless the person reading you
  needs them, and if they do, the minimum.

## What the hook enforces

| Action | Outcome |
|---|---|
| `git push --force`, `-f`, refspec `+ref` | BLOCK |
| `git push --force-with-lease` | CONFIRM |
| `git clean -x` / `-X` | BLOCK |
| `git clean -f`, `git checkout -- .`, `git restore .` | CONFIRM |
| `git reset --hard` | CONFIRM if it would lose uncommitted changes, files git does not follow, or commits found nowhere else, or if that cannot be told |
| `git push --delete`, refspec `:branch` (deletes a branch or a tag on the remote) | CONFIRM |
| `git branch -D` | CONFIRM if it would lose commits found in no other branch, remote branch or tag, or if that cannot be told |
| `git stash drop`, `git stash clear` | CONFIRM |
| GitHub MCP tool that closes, deletes or archives (`state: closed`, `delete_*`) | CONFIRM |
| GitHub MCP tool that modifies a repo marked production in `prod_patterns` | BLOCK |

The git rows hold, with the project's `deny_commands` and `ask_commands`, also
for git launched by Python or Node code in a heredoc or in `python3 -c` /
`node -e`, as a string to a shell or as an argument list
(`subprocess.run(["git", "push", …])`, `spawn("git", […])`), also when the list
is held in a variable or the launcher is imported under another name. Since 2026-12-14:
before, a list pushed to main past a project rule that confirms every push.
Details and limits in `filesystem-shell-secrets.md`.

The rules on personal data are rules of conduct: no hook can recognize a tax
code in a query. The agent enforces them, and whoever supervises it.
