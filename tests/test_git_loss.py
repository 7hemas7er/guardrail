#!/usr/bin/env python3
"""`git reset --hard` and `git branch -D` ask only when something would be lost
(hooks/git_loss.py), on repositories made for the purpose. Usage: python3 tests/test_git_loss.py"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

GUARD = Path(__file__).resolve().parent.parent / "hooks" / "guard.py"
ENV = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
ENV.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com",
           GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com")


def git(where: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(where), *args], check=True, capture_output=True, text=True, env=ENV).stdout.strip()


def commit(where: Path, name: str, content: str = "x\n") -> None:
    (where / name).parent.mkdir(parents=True, exist_ok=True)
    (where / name).write_text(content, encoding="utf-8")
    git(where, "add", "-f", name)
    git(where, "commit", "-qm", f"add {name}")


def make(base: Path) -> None:
    """A project with a remote and, for each thing that may be lost, a branch or a worktree."""
    remote, repo = base / "remote.git", base / "repo"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(remote)], check=True, env=ENV)
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True, env=ENV)
    (repo / ".guardrail.json").write_text("{}", encoding="utf-8")
    commit(repo, ".gitignore", ".env\n.guardrail.json\nwt/\n")
    commit(repo, "a.txt")
    git(repo, "remote", "add", "origin", str(remote))
    git(repo, "branch", "old")  # an ancestor of main
    commit(repo, "b.txt")
    git(repo, "push", "-q", "origin", "main")
    for branch, file in (("merged", "m.txt"), ("pushed", "p.txt"), ("only-here", "o.txt"), ("tagged", "t.txt"), ("with-env", ".env"), ("with-folder", "notes/x.txt")):
        git(repo, "switch", "-qc", branch, "main")
        commit(repo, file)
    git(repo, "push", "-q", "origin", "pushed")
    git(repo, "tag", "-a", "-m", "v1", "v1", "tagged")
    git(repo, "branch", "twin-1", "main")
    git(repo, "switch", "-q", "twin-1")
    commit(repo, "twin.txt")
    git(repo, "branch", "twin-2")
    git(repo, "switch", "-q", "main")
    git(repo, "merge", "-q", "--no-ff", "-m", "merge", "merged")
    git(repo, "symbolic-ref", "refs/heads/alias", "refs/heads/only-here")
    for name, start in (("clean", "main"), ("changed", "main"), ("staged", "main"), ("untracked", "main"), ("ignored", "main"), ("in-the-way", "main"),
                        ("hidden", "main"), ("skipped", "main"), ("ahead", "main"), ("halfway", "main"), ("ahead-pushed", "main")):
        git(repo, "worktree", "add", "-q", "-b", f"wt-{name}", f"wt/{name}", start)
    wt = repo / "wt"
    git(repo, "worktree", "add", "-q", "--detach", "wt/detached", "main")
    commit(wt / "detached", "d.txt")
    git(repo, "worktree", "add", "-q", "--detach", "wt/detached-old", "old")
    (wt / "changed" / "a.txt").write_text("changed\n", encoding="utf-8")
    (wt / "staged" / "new.txt").write_text("new\n", encoding="utf-8")
    git(wt / "staged", "add", "new.txt")
    (wt / "untracked" / "free.txt").write_text("free\n", encoding="utf-8")
    (wt / "ignored" / ".env").write_text("X=1\n", encoding="utf-8")
    (wt / "in-the-way" / "notes").write_text("a file\n", encoding="utf-8")
    for name, option in (("hidden", "--assume-unchanged"), ("skipped", "--skip-worktree")):
        git(wt / name, "update-index", option, "a.txt")
        (wt / name / "a.txt").write_text("mine\n", encoding="utf-8")
    commit(wt / "ahead", "ahead.txt")
    commit(wt / "ahead-pushed", "ahead-pushed.txt")
    git(wt / "ahead-pushed", "push", "-q", "origin", "wt-ahead-pushed")
    git(wt / "halfway", "merge", "-q", "--no-ff", "--no-commit", "-s", "ours", "only-here")
    other = base / "other"
    subprocess.run(["git", "clone", "-q", str(remote), str(other)], check=True, env=ENV, capture_output=True)
    (base / "plain").mkdir()
    shutil.copy(repo / ".guardrail.json", base / "plain")
    prunes = base / "prunes"
    subprocess.run(["git", "clone", "-q", str(remote), str(prunes)], check=True, env=ENV, capture_output=True)
    shutil.copy(repo / ".guardrail.json", prunes)
    git(prunes, "branch", "--no-track", "pushed", "origin/pushed")
    git(prunes, "config", "remote.origin.prune", "true")
    recurses = base / "recurses"
    subprocess.run(["git", "clone", "-q", str(remote), str(recurses)], check=True, env=ENV, capture_output=True)
    shutil.copy(repo / ".guardrail.json", recurses)
    git(recurses, "config", "submodule.recurse", "true")
    for name, setting, value in (("mirror", "remote.origin.fetch", "+refs/heads/*:refs/heads/*"), ("elsewhere", "core.worktree", str(other))):
        subprocess.run(["git", "clone", "-q", str(remote), str(base / name)], check=True, env=ENV, capture_output=True)
        shutil.copy(repo / ".guardrail.json", base / name)
        git(base / name, "branch", "--no-track", "pushed", "origin/pushed")
        git(base / name, "config", setting, value)
    (wt / "skipped" / "sub").mkdir()
    (repo / "clean.sh").write_text("git branch -D merged\n", encoding="utf-8")


# (name, folder, command, answer, words of the reason)
CASES = [
    # reset --hard: nothing to lose
    ("reset, new worktree to a branch", "repo/wt/clean", "git reset --hard only-here", "allow", ""),
    ("reset, no commit named", "repo/wt/clean", "git reset --hard", "allow", ""),
    ("reset, back to a commit of main", "repo/wt/clean", "git reset --hard HEAD~1", "allow", ""),
    ("reset, quiet", "repo/wt/clean", "git reset -q --hard main", "allow", ""),
    ("reset, commits that are pushed", "repo/wt/ahead-pushed", "git reset --hard main", "allow", ""),
    ("reset, detached on a commit of a branch", "repo/wt/detached-old", "git reset --hard main", "allow", ""),
    ("reset, untracked file that stays", "repo/wt/untracked", "git reset --hard only-here", "allow", ""),
    ("reset, ignored file that stays", "repo/wt/ignored", "git reset --hard only-here", "allow", ""),
    ("reset after cd and things that only read", "repo", "cd @/repo/wt/clean && git status --short | head; git log -1 --format='%h %s'; git reset --hard main && ls && touch x", "allow", ""),
    ("reset after cd in quotes", "repo/wt/clean", "cd '@/repo/wt/clean' && git reset --hard main && git log --oneline | head -3", "allow", ""),
    ("reset, and ordinary work after it", "repo/wt/clean", "git reset --hard main && git switch -qc fix-1 && git add x && git commit -qm 'x' && git push -q -u origin fix-1; for f in *; do git log -1 $f; done", "allow", ""),
    ("reset, in a pipe that only reads", "repo/wt/clean", "git reset --hard main 2>&1 | grep HEAD | cut -c1-90 && git commit -q --allow-empty -m x", "allow", ""),
    ("reset, a space escaped", "repo/wt/clean", "git log -1 --format=%H\\ %s main && git reset --hard main", "allow", ""),
    ("reset with -C", "repo", "git -C wt/clean reset --hard main 2>&1 | tail -1", "allow", ""),
    ("reset, lines joined", "repo/wt/clean", "git status --short 2>/dev/null && \\\n  git reset --hard \\\n  main", "allow", ""),
    ("reset, a $( ) that only reads", "repo/wt/clean", "echo \"on $(git rev-parse --short HEAD)\"; git reset --hard main", "allow", ""),
    # reset --hard: something to lose
    ("reset, changed file", "repo/wt/changed", "git reset --hard main", "ask", "uncommitted changes to 1 file."),
    ("reset, changed file, no commit named", "repo/wt/changed", "git reset --hard", "ask", "uncommitted changes"),
    ("reset, quiet, changed file", "repo/wt/changed", "git reset -q --hard main", "ask", "uncommitted changes"),
    ("reset, staged new file", "repo/wt/staged", "git reset --hard main", "ask", "uncommitted changes"),
    ("reset, commit nowhere else", "repo/wt/ahead", "git reset --hard main", "ask", "1 commit found in no other branch or tag"),
    ("reset, detached commit nowhere else", "repo/wt/detached", "git reset --hard main", "ask", "1 commit found"),
    ("reset, ignored .env overwritten", "repo/wt/ignored", "git reset --hard with-env", "ask", "git does not follow"),
    ("reset, a file where a folder goes", "repo/wt/in-the-way", "git reset --hard with-folder", "ask", "git does not follow"),
    ("reset, assume-unchanged", "repo/wt/hidden", "git reset --hard only-here", "ask", ""),
    ("reset, skip-worktree", "repo/wt/skipped", "git reset --hard only-here", "ask", ""),
    ("reset, merge halfway", "repo/wt/halfway", "git reset --hard HEAD", "ask", "left halfway"),
    # reset --hard: the line does not let us say
    ("reset, unknown commit", "repo/wt/clean", "git reset --hard nowhere", "ask", ""),
    ("reset, commit in a variable", "repo/wt/clean", "git reset --hard $TARGET", "ask", ""),
    ("reset after a fetch", "repo/wt/clean", "git fetch origin && git reset --hard origin/main", "ask", ""),
    ("reset after a stash pop", "repo/wt/clean", "git stash pop; git reset --hard main", "ask", ""),
    ("reset after a commit", "repo/wt/clean", "git commit -qam wip && git reset --hard HEAD~1", "ask", ""),
    ("reset after a switch", "repo/wt/clean", "git switch -q wt-ahead && git reset --hard main", "ask", ""),
    ("reset after a mv", "repo/wt/clean", "mv ../../mine a.txt; git reset --hard main", "ask", ""),
    ("reset after a write", "repo/wt/clean", "echo x > a.txt; git reset --hard main", "ask", ""),
    ("reset after a write, quotes escaped", "repo/wt/clean", "echo \\\" > a.txt \\\"; git reset --hard main", "ask", ""),
    ("reset after git log --output", "repo/wt/clean", "git log --output=a.txt; git reset --hard main", "ask", ""),
    ("reset after a $( ) that writes", "repo/wt/clean", "echo \"$(mv ../../mine a.txt)\"; git reset --hard main", "ask", ""),
    ("reset after backticks", "repo/wt/clean", "echo `mv ../../mine a.txt`; git reset --hard main", "ask", ""),
    ("reset in a loop", "repo/wt/clean", "while read l; do git reset --hard main; python3 edit.py; done", "ask", ""),
    ("reset in a function", "repo/wt/clean", "f() { ls; git reset --hard main; }; python3 edit.py; f", "ask", ""),
    ("reset in the background", "repo/wt/clean", "git reset --hard main & python3 edit.py", "ask", ""),
    ("reset, in a pipe with a commit", "repo/wt/clean", "git reset --hard main | git commit -q --allow-empty -m x", "ask", ""),
    ("reset, in a pipe with a commit further on", "repo/wt/clean", "git reset --hard main 2>&1 | tail -1 | git commit -q --allow-empty -m x", "ask", ""),
    ("reset, in a pipe with a program we do not know", "repo/wt/clean", "git reset --hard main | python3 edit.py", "ask", ""),
    ("two resets", "repo/wt/clean", "git reset --hard main; git reset --hard HEAD~1", "ask", ""),
    ("reset and branch -D", "repo/wt/clean", "git reset --hard main && git branch -D merged", "ask", ""),
    ("reset, GIT_DIR in front", "repo/wt/clean", "GIT_WORK_TREE=../changed git reset --hard main", "ask", ""),
    ("reset with -c", "repo/wt/clean", "git -c core.worktree=../changed reset --hard main", "ask", ""),
    ("reset after an export", "repo/wt/clean", "export GIT_WORK_TREE=../changed; git reset --hard main", "ask", ""),
    ("reset, cd to a changed worktree", "repo/wt/clean", "cd ../changed && git reset --hard main", "ask", "uncommitted"),
    ("reset, -C to a changed worktree", "repo/wt/clean", "git -C ../changed reset --hard main", "ask", "uncommitted"),
    ("reset, a cd that may not run", "repo/wt/changed", "grep -q x a.txt && cd ../clean; git reset --hard main", "ask", "uncommitted"),
    ("reset, a cd after ||", "repo/wt/changed", "true || cd ../clean && git reset --hard main", "ask", "uncommitted"),
    ("reset, cd in parentheses", "repo/wt/changed", "(cd ../clean && ls); git reset --hard main", "ask", ""),
    ("reset, cd in a pipe", "repo/wt/changed", "cd ../clean | cat; git reset --hard main", "ask", ""),
    ("reset, cd in a $( )", "repo/wt/changed", "echo \"$(cd ../clean && pwd)\"; git reset --hard main", "ask", "uncommitted"),
    ("reset, cd to a variable", "repo/wt/clean", "cd $W && git reset --hard main", "ask", ""),
    ("reset, cd to a folder that is not there", "repo/wt/changed", "cd ../nowhere; git reset --hard main", "ask", ""),
    ("reset in another repository", "repo", "git -C @/other reset --hard main", "ask", ""),
    ("reset, folder that is not a repository", "plain", "git reset --hard main", "ask", ""),
    ("reset in a string for bash", "repo/wt/clean", "bash -c 'git reset --hard main'", "ask", "inside a string"),
    ("reset on another machine", "repo/wt/clean", "ssh host 'git reset --hard main'", "ask", ""),
    ("reset here and on another machine", "repo/wt/clean", "git reset --hard main; ssh host 'git reset --hard main'", "ask", ""),
    ("reset, and one in Python", "repo/wt/clean", "git reset --hard main; python3 -c 'import os; os.system(\"git reset --hard main\")'", "ask", ""),
    ("reset, and the branch that holds the commits moved", "repo/wt/ahead-pushed", "git reset --hard main && git branch -f pushed main", "ask", ""),
    ("reset, and a tag deleted", "repo/wt/clean", "git reset --hard main && git tag -d v1", "ask", ""),
    ("reset, and a branch made again", "repo/wt/clean", "git reset --hard main && git switch -q -C pushed main", "ask", ""),
    ("reset, and a checkout -B", "repo/wt/clean", "git reset --hard main && git checkout -q -B pushed", "ask", ""),
    ("reset, and one cut short elsewhere", "repo/wt/clean", "git reset --hard main && git -C ../changed reset --har", "ask", ""),
    ("reset, and a checkout -f elsewhere", "repo/wt/clean", "git reset --hard main && git -C ../changed checkout -f", "ask", ""),
    ("reset, and an amended commit", "repo/wt/clean", "git reset --hard main && git commit --amend -m x", "ask", ""),
    ("reset, and a branch deleted in a loop", "repo/wt/clean", "git reset --hard main; for b in $(ls); do git branch -d $b; done", "ask", ""),
    ("reset, and branches deleted by xargs", "repo/wt/clean", "git reset --hard main; git branch --merged | xargs git branch -d", "ask", ""),
    ("reset, and a fetch that prunes by setting", "prunes", "git reset --hard && git fetch -q", "ask", ""),
    ("reset that writes the submodules", "recurses", "git reset --hard HEAD", "ask", ""),
    ("reset of the files of another folder", "elsewhere", "git reset --hard", "ask", ""),
    ("reset in a folder below, a file marked above", "repo/wt/skipped/sub", "git reset --hard main", "ask", ""),
    ("reset, a cd in parentheses later on", "repo/wt/changed", "ls; (cd ../clean; ls) && git reset --hard main", "ask", ""),
    ("reset, another folder by option", "repo/wt/clean", "git --work-tree=../changed reset --hard main", "ask", ""),
    ("reset, many cd that may not run", "repo/wt/clean", " ; ".join(["false && cd .."] * 12) + "; git reset --hard main", "ask", ""),
    ("reset, and a stash dropped", "repo/wt/clean", "git reset --hard main; git stash drop", "ask", ""),
    ("reset, and a block", "repo/wt/clean", "git reset --hard main; git push --force", "deny", ""),
    # branch -D: nothing to lose
    ("branch, merged", "repo", "git branch -D merged", "allow", ""),
    ("branch, pushed", "repo", "git branch -D pushed", "allow", ""),
    ("branch, tagged", "repo", "git branch -D tagged", "allow", ""),
    ("branch, one of two that are the same", "repo", "git branch -q -D twin-1", "allow", ""),
    ("branch, several", "repo", "git branch -D merged old pushed && git log --oneline -1", "allow", ""),
    ("branch, after its worktree", "repo", "git worktree remove wt/clean && git worktree prune && git branch -D wt-clean; git worktree list", "allow", ""),
    ("branch, two times", "repo", "git worktree remove wt/clean && git branch -D wt-clean; git worktree remove wt/untracked && git branch -D wt-untracked", "allow", ""),
    ("branch, from a worktree", "repo/wt/clean", "cd @/repo && git branch -D merged", "allow", ""),
    ("branch, after a switch", "repo/wt/clean", "git switch -q old && git branch -D wt-clean", "allow", ""),
    ("branch, after pipes that only read", "repo", "git worktree remove wt/clean 2>&1 | tail -1; git log --oneline | head -3; git branch -D wt-clean | cut -c1-90", "allow", ""),
    ("branch, a commit after it", "repo", "git branch -D merged && git commit -qm x && ssh host 'git tag -d v1'", "allow", ""),
    ("branch, pull after it", "repo", "git branch -D merged && git pull -q --ff-only", "allow", ""),
    ("branch, after the merge of its pull request", "repo", "gh pr merge 12 --merge 2>&1 | tail -1; git fetch -q origin; git worktree remove wt/ahead-pushed && git branch -q -D wt-ahead-pushed; git merge -q --ff-only origin/main", "allow", ""),
    ("branch, after a push and a pull", "repo", "git push -q -u origin main && git pull -q --ff-only && ssh host 'ls' && git branch -D merged", "allow", ""),
    # branch -D: something to lose
    ("branch, nowhere else", "repo", "git branch -D only-here", "ask", "1 commit found in no other branch or tag"),
    ("branch, one of several", "repo", "git branch -D merged only-here", "ask", "1 commit found"),
    ("branch, two that are the same", "repo", "git branch -D twin-1 twin-2", "ask", "1 commit found"),
    ("branch, two that are the same, two commands", "repo", "git branch -D twin-1; git branch -D twin-2", "ask", "1 commit found"),
    # branch -D: the line does not let us say
    ("branch that is not there", "repo", "git branch -D nowhere", "ask", ""),
    ("branch, by its place", "repo", "git branch -D @{-1}", "ask", ""),
    ("branch in a variable", "repo", "git branch -D $B", "ask", ""),
    ("branch, a glob", "repo", "git branch -D mer*", "ask", ""),
    ("branch of the remote", "repo", "git branch -D -r origin/pushed", "ask", ""),
    ("branch, options together", "repo", "git branch -Dq only-here", "ask", ""),
    ("branch, -d -f", "repo", "git branch -d -f only-here", "ask", ""),
    ("branch, --delete --force", "repo", "git branch --delete --force only-here", "ask", ""),
    ("branch, worktree removed by force", "repo", "git worktree remove --force wt/changed && git branch -D wt-changed", "ask", ""),
    ("branch, and its remote one", "repo", "git branch -D pushed && git branch -dr origin/pushed", "ask", ""),
    ("branch, and another by -qD", "repo", "git branch -D merged && git branch -qD only-here", "ask", ""),
    ("branch, and another by -Dq", "repo", "git branch -D merged && git branch -Dq only-here", "ask", ""),
    ("branch, and another by --delete --force", "repo", "git branch -D merged && git branch --delete --force only-here", "ask", ""),
    ("branch, and another overwritten", "repo", "git branch -D merged && git branch -M main only-here", "ask", ""),
    ("branch, and its tag", "repo", "git branch -D tagged && git tag --delete v1", "ask", ""),
    ("branch, and its tag in a string", "repo", "git branch -D tagged; bash -c 'git tag -d v1'", "ask", ""),
    ("branch, and its tag by eval", "repo", "git branch -D tagged; eval 'git tag -d v1'", "ask", ""),
    ("branch, and its tag in backticks", "repo", "git branch -D tagged; echo `git tag -d v1`", "ask", ""),
    ("branch, and its tag by find", "repo", "git branch -D tagged; find . -maxdepth 0 -exec git tag -d v1 \\;", "ask", ""),
    ("branch, a fetch that writes the branches by setting", "mirror", "git branch -D pushed; git fetch -q", "ask", ""),
    ("branch, and its remote one by a refspec", "repo", "git branch -D merged && git fetch origin +main:pushed", "ask", ""),
    ("branch, and gh pr merge -d", "repo", "git branch -D pushed && gh pr merge 12 -d", "ask", ""),
    ("branch, a fetch set to prune after it", "prunes", "git branch -D pushed; git fetch -q", "ask", ""),
    ("branch, and the remote ones pruned", "repo", "git branch -D pushed; git fetch --prune", "ask", ""),
    ("branch after a fetch that prunes", "repo", "git fetch -p && git branch -D pushed", "ask", ""),
    ("branch after a fetch set to prune", "prunes", "git fetch -q origin && git branch -D pushed", "ask", ""),
    ("branch, set to prune, no fetch", "prunes", "git branch -D pushed", "allow", ""),
    ("branch after a fetch that writes branches", "repo", "git fetch origin +main:tagged && git branch -D merged", "ask", ""),
    ("branch after a pull that may rebase", "repo", "git pull -q && git branch -D merged", "ask", ""),
    ("branch after a push that deletes", "repo", "git push origin :pushed && git branch -D pushed", "ask", ""),
    ("branch after gh pr merge -d", "repo", "gh pr merge 12 -sd && git branch -D pushed", "ask", ""),
    ("branch after gh pr checkout", "repo", "gh pr checkout 12 -f && git branch -D pushed", "ask", ""),
    ("branch after a program we do not know", "repo", "python3 tidy.py && git branch -D pushed", "ask", ""),
    ("branch after a commit", "repo/wt/changed", "git commit -qam wip && git switch -q old && git branch -D wt-changed", "ask", ""),
    ("branch after a commit in its worktree", "repo", "git -C wt/changed commit -qam wip && git worktree remove wt/changed && git branch -D wt-changed", "ask", ""),
    ("branch after a merge", "repo/wt/clean", "git merge -q --no-ff -m x pushed && git switch -q old && git branch -D wt-clean", "ask", ""),
    ("branch, in a pipe with a switch", "repo", "git switch -q merged | git branch -D merged", "ask", ""),
    ("branch, two in a pipe with tail between", "repo", "git worktree remove wt/clean | tail -1 | git branch -D wt-clean", "ask", ""),
    ("branch after a reset", "repo", "git reset --soft old && git branch -D merged", "ask", ""),
    ("branch in a script", "repo", "bash clean.sh", "ask", "the script clean.sh"),
    # what does not delete still passes
    ("branch -d", "repo", "git branch -d only-here", "allow", ""),
    ("reset without --hard", "repo/wt/changed", "git reset -q main", "allow", ""),
    ("a message that names it", "repo", "git commit -m 'do not use reset with --hard, nor branch -d with --force'", "allow", ""),
]


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="git-loss-test-") as tmp:
        base = Path(tmp).resolve()
        make(base)
        env = dict(ENV, HOME=str(base), GUARDRAIL_LOG=str(base / "log.jsonl"), GUARDRAIL_MASK_MAP=str(base / "no-map.tsv"))
        for key in ("GUARDRAIL_CONFIG", "GUARDRAIL_DISABLE", "CLAUDE_PROJECT_DIR"):
            env.pop(key, None)

        def state() -> str:
            return git(base / "repo", "for-each-ref") + "".join(
                git(folder, "status", "--porcelain") + git(folder, "rev-parse", "HEAD") for folder in sorted((base / "repo" / "wt").iterdir()))

        def run(case: tuple) -> bool:
            name, folder, command, expected, words = case
            payload = {"session_id": "t", "cwd": str(base / folder), "tool_name": "Bash", "tool_input": {"command": command.replace("@/", f"{base}/")}}
            done = subprocess.run([sys.executable, str(GUARD)], input=json.dumps(payload), capture_output=True, text=True, env=env, timeout=20, check=False)
            answer = json.loads(done.stdout)["hookSpecificOutput"] if done.stdout.strip() else {}
            got, reason = answer.get("permissionDecision", "allow"), answer.get("permissionDecisionReason", "")
            ok = got == expected and words in reason and not done.returncode and not done.stderr
            print(f"{'ok  ' if ok else 'FAIL'}  expected={expected:<5} got={got:<5}  {name}" + ("" if ok else f"\n      {reason[:300]} {done.stderr[:300]}"))
            return ok

        before = state()
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(run, CASES))
        untouched = state() == before
        print(f"{'ok  ' if untouched else 'FAIL'}  the repositories are as they were")
        noted = (base / "log.jsonl").read_text(encoding="utf-8").count('"nothing-lost"')
        spared = sum(case[3] == "allow" for case in CASES) - 3  # the last three name nothing that asks
        print(f"{'ok  ' if noted == spared else 'FAIL'}  {noted} of {spared} questions not asked are in the log")
    failures = results.count(False) + (not untouched) + (noted != spared)
    print(f"\n{len(CASES) + 2 - failures}/{len(CASES) + 2} green")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
