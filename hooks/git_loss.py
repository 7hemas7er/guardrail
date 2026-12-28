"""What a `git reset --hard` or a `git branch -D` would lose, asked to git itself.

guard.py asked about the two of them every time. In the sessions of two machines
(2026-12-28, docs/cases/2026-12-28-git-commands-that-lose-nothing.md) they were most often
a new worktree moved to the branch to work on, and the branch of a merged pull request
deleted: nothing to lose, and a question that is always answered yes is no longer read.

Each function answers with what would be lost, in words, or "" for nothing. When it cannot
tell (not a repository, a commit that is not there, git that does not answer in time) it
raises Unknown, and guard.py asks as before. Nothing here changes the repository.
"""
from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path

SECONDS = 2.0  # for all the questions about one command: the hook has 10, and scripts to read
# An operation left halfway: `reset --hard` drops it, and `status` may have nothing to show.
HALFWAY = ("MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply")
# With one of these git looks at another repository, or another index, than the folder's.
REDIRECTED = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_NAMESPACE", "GIT_OBJECT_DIRECTORY")
# Set so, a fetch or a push drops the remote branches that are no longer there, and what they
# hold, or writes over the branches of this repository (a mirror).
DROPS = re.compile(r"(?:fetch|remote\..*)\.(?:prune(?:tags)?|mirror)(?!=false$)|remote\..*\.fetch=.*:refs/heads/", re.I)
# Set so, a reset writes files that nobody here looks at: those of the submodules, or of
# another folder.
ELSEWHERE = re.compile(r"(?:submodule\.recurse(?!=false$)|core\.worktree)", re.I)


class Unknown(Exception):
    """Git did not answer, or the answer does not say."""


class Repository:
    def __init__(self, folder: str):
        if any(name in os.environ for name in REDIRECTED):
            raise Unknown
        self.folder = folder
        self.until = time.monotonic() + SECONDS
        # No lock, so nothing is written, not even the refreshed index; nothing is downloaded.
        self.env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}

    def git(self, *args: str, given: str = "") -> str:
        try:
            done = subprocess.run(
                ["git", "-C", self.folder, "-c", "core.fsmonitor=false", *args],
                input=given, capture_output=True, encoding="utf-8", errors="surrogateescape",
                timeout=max(self.until - time.monotonic(), 0.01), env=self.env, check=False,
            )
        except (OSError, ValueError, subprocess.SubprocessError):
            raise Unknown from None
        if done.returncode:
            raise Unknown
        return done.stdout

    def is_set(self, setting: re.Pattern[str]) -> bool:
        return any(setting.match(line) for line in self.git("config", "--list").splitlines())

    def commit(self, name: str) -> str:
        return self.git("rev-parse", "--verify", "--quiet", "--end-of-options", name + "^{commit}").strip()

    def refs(self) -> dict[str, str]:
        """The branches, those of the remotes and the tags; for a symbolic one, what it follows."""
        listed = self.git("for-each-ref", "--format=%(refname) %(symref)", "refs/heads", "refs/remotes", "refs/tags")
        return dict(line.split(" ", 1) for line in listed.splitlines())

    def only_in(self, commits: list[str], gone: set[str], *kept: str) -> int:
        """How many commits `commits` lead to that neither `kept` nor any ref does, once the
        refs `gone` are not there. The reflog does not count: it expires, and nobody reads it."""
        others = [ref for ref, follows in self.refs().items() if ref not in gone and follows not in gone]
        given = "\n".join([*commits, *("^" + name for name in (*kept, *others))])
        return int(self.git("rev-list", "--count", "--stdin", given=given + "\n"))


def commits(count: int) -> str:
    return f"{count} commit{'s' * (count != 1)} found in no other branch or tag" if count else ""


def lost_by_reset(folder: str, target: str, fetches: bool = False) -> str:
    """What `git reset --hard <target>`, run in `folder`, would lose. `fetches`: there is a
    fetch, or a push, on the same line."""
    repository = Repository(folder)
    if repository.is_set(ELSEWHERE) or (fetches and repository.is_set(DROPS)):
        raise Unknown
    top, git_dir = repository.git("rev-parse", "--show-toplevel", "--absolute-git-dir").splitlines()
    repository.folder = top  # from a folder below, some of the questions are about that folder
    head, new = repository.commit("HEAD"), repository.commit(target)
    if any(os.path.lexists(os.path.join(git_dir, name)) for name in HALFWAY):
        return "an operation left halfway (merge, rebase, cherry-pick)"
    changed = repository.git("status", "--porcelain", "-z", "--no-renames", "--untracked-files=no", "--ignore-submodules=none")
    if changed:
        count = changed.count("\0")
        return f"the uncommitted changes to {count} file{'s' * (count != 1)}"
    # `H` is a file git compares with the commit. The others (`git update-index
    # --assume-unchanged`, `--skip-worktree`) may have changes that `status` keeps quiet about.
    if any(not line.startswith("H ") for line in repository.git("ls-files", "-v").splitlines()):
        raise Unknown
    # A file git does not follow, even an ignored one like `.env`, is overwritten without a
    # word if the commit has one in its place, or a folder.
    added = repository.git("diff-tree", "-r", "-z", "--name-only", "--no-renames", "--diff-filter=A", head, new)
    if any(in_the_way(Path(top), name) for name in added.split("\0") if name):
        return "files that git does not follow, where the commit has its own"
    branch = repository.git("rev-parse", "--symbolic-full-name", "HEAD").strip()
    return commits(repository.only_in([head], {branch}, new))


def in_the_way(top: Path, name: str) -> bool:
    """Is there something where a checkout would write the new file `name`?"""
    path = top / name
    if os.path.lexists(path):
        return True
    folders = [folder for folder in path.parents if folder != top and top in folder.parents]
    return any(os.path.lexists(folder) and (folder.is_symlink() or not folder.is_dir()) for folder in folders)


def lost_by_branch_delete(folder: str, names: list[str], fetches: bool = False) -> str:
    """What `git branch -D <names>`, run in `folder`, would lose. `fetches`: as above."""
    repository = Repository(folder)
    if fetches and repository.is_set(DROPS):
        raise Unknown
    gone = {f"refs/heads/{name}" for name in names}
    return commits(repository.only_in([repository.commit(ref) for ref in sorted(gone)], gone))
