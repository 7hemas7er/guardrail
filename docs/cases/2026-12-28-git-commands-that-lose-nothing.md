# Git commands that lose nothing — 2026-12-28

`git reset --hard` and `git branch -D` asked every time. On one machine they were 61 of the
339 confirmations of two weeks:

- 32 `git reset --hard <branch>`, nearly all of them the first command of an agent in a
  worktree just made, to move it to the branch to work on;
- 29 `git branch -D`, after the pull request was merged and the worktree removed.

There was nothing to lose, and the question could not say so: it was the same as for a
folder with a day of work in it. A question that is always answered yes is no longer read
([2026-12-22](2026-12-22-questions-always-answered-yes.md)).

## The change

The hook asks git (`hooks/git_loss.py`), and asks the person only if something would go:

| Command | Asks if there is |
|---|---|
| `git reset --hard` | an uncommitted change in a file git follows; a file git does not follow, even an ignored one like `.env`, where the commit has its own; a merge or a rebase left halfway; a commit no other branch, remote branch or tag leads to |
| `git branch -D` | a commit no other branch, remote branch or tag leads to |

The question now says what would be lost: "Here it would lose the uncommitted changes to 3
files". The reflog does not count as a place where a commit is safe.

Git is asked before the line runs, so the answer is good only if the line does not change it:

- in front of the command there may be only commands known not to (`cd`, `git status`, `ls`;
  for a branch also `git worktree remove`, `git fetch`, `gh pr merge`), one after the other,
  outside loops, functions and parentheses;
- after it, the git commands must be among those that leave every branch and tag leading to
  the commits it led to (`git log`, `git commit`, `git switch -c`), not `git tag -d`.

The commit and the branches must be written out, and the repository must be the project's. In
every other case, and when git does not answer within 2 seconds, the question is asked as
before. The same command in a script, in `bash -c`, over `ssh` or in Python always asks.

A question not asked leaves a line in the log, with the verdict `nothing-lost`.

Read again with the new rule, all 32 `git reset --hard` and 12 of the 29 `git branch -D` are
written in a way that lets git be asked. What git would have said then is not known.

## What passed until now

`git reset -q --hard`, `git branch -Dq x`, `git branch -d -f x` and `git branch --delete
--force x` were not recognized, and did not ask at all. Now they do.

## What the review found in the first draft

The first draft looked only at what stands in front of the command. A reviewer that tried to
lose work without a question did it by what follows, and each of these had asked before:

| Line | What went |
|---|---|
| `git branch -D merged && git branch -qD other` | the commits of `other`: the answer about the first branch covered the second |
| `git reset --hard main && git tag -d keep` | the commits that only the tag held |
| `git reset --hard && git -C ../wt checkout -f` | the changes in the other worktree |
| `git branch -D x; git fetch`, with `fetch.prune` set | the commits that only the remote branch held |

So what follows is judged by a closed list too, and not by a list of what is dangerous.

The same list was then used for what comes before a `branch -D`, and a second reading found
that it is not the same thing: in `git commit -am wip && git switch main && git branch -D x`
the commit is made on `x` after git was asked. In front, nothing may make a commit.

Then the lines were made at random, by putting together some fifty git and shell commands,
each on a new repository with branches, worktrees, tags and changes also made at random. Where the
hook asked nothing the line was run, and what no ref led to any more was counted. The first
draft lost work in 9 lines of 1,337. The final version in none of 3,464.

## Limits

- **Squash merges.** The commits of the branch are not in `main`, only their content is: git
  says they would be lost, and the question stays. Of 142 branches deleted in past sessions,
  38 have commits that no ref leads to today, 36 of them in one project that merges by squash.
- `git worktree remove --force` on the same line keeps the question: it throws away the
  changes in the worktree. Alone it does not ask, as before.
- The remote branches are as the last `git fetch` left them. This is what `git branch -d`
  goes by too. With a `git fetch` on the same line, a remote branch that somebody has
  rewritten in the meantime no longer holds the old commits: they stay in its reflog
  (`git reflog origin/x`).
- `git checkout -f` and `git branch -f` alone do not ask, as before.
- Another session that writes in the same folder in the instant between the check and the
  command is not seen.
