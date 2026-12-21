#!/usr/bin/env python3
"""Checks that guardrail only controls the projects that opted in.

Runs hooks/guard.py without GUARDRAIL_CONFIG, with a fake home and fake folders:
a forbidden command must pass where there is no .guardrail.json and be blocked
where there is one, also in a subfolder, under a configured parent directory, or
after a `cd` out of the project. Where it is off, only the rules that protect
guardrail itself apply, plus masking, which applies wherever the map exists.
Exits 1 at the first failure.
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUARD = ROOT / "hooks" / "guard.py"
FORBIDDEN = {"tool_name": "Bash", "tool_input": {"command": 'rm -rf "$GUARDRAIL_CANARY"'}}


# The hook with no time to scan a script: what it answers when a slow machine runs out of it.
NO_TIME = ("-c", f"import sys; sys.path.insert(0, {str(GUARD.parent)!r}); import guard; guard.SCAN_SECONDS = 0.0; sys.exit(guard.main())")


def outcome(home: Path, cwd: Path, project: Path | None = None, mask_map: Path | None = None, tool: dict = FORBIDDEN,
            hook: tuple[str, ...] = (str(GUARD),)) -> str:
    env = dict(os.environ, HOME=str(home), GUARDRAIL_MASK_MAP=str(mask_map or home / "no-map.tsv"), GUARDRAIL_LOG=os.devnull)
    for key in ("GUARDRAIL_CONFIG", "GUARDRAIL_DISABLE", "CLAUDE_PROJECT_DIR"):
        env.pop(key, None)
    if project:
        env["CLAUDE_PROJECT_DIR"] = str(project)
    proc = subprocess.run(
        [sys.executable, *hook],
        input=json.dumps({**tool, "cwd": str(cwd), "session_id": "test"}),
        capture_output=True,
        text=True,
        env=env,
        check=False,
        timeout=10,
    )
    if proc.returncode != 0:
        raise AssertionError(f"exit {proc.returncode}: {proc.stderr[:300]}")
    if not proc.stdout.strip():
        return "allow"
    return json.loads(proc.stdout)["hookSpecificOutput"].get("permissionDecision", "allow")


def check(name: str, got: str, expected: str) -> int:
    ok = got == expected
    print(f"{'ok  ' if ok else 'FAIL'}  expected={expected:<5} got={got:<5}  {name}")
    return 0 if ok else 1


def unscanned_scripts(home: Path, free: Path) -> int:
    """A script the hook does not read to the end asks for a confirmation instead of
    passing unseen (2026-12-20: nvm 0.42.0 brought nvm.sh over the limit, and the case
    that expects deny_commands to apply to it failed)."""
    failures = 0
    project = home / "large"
    (project / ".git").mkdir(parents=True)
    dangerous = (ROOT / "tests" / "fixtures" / "dangerous.sh").read_text(encoding="utf-8")

    def configure(*approved: Path) -> None:
        entries = [{"path": rf"{p.stem}\{p.suffix}$", "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in approved]
        config = {"deny_commands": [r"forbidden-tool\b"], "allow_scripts": entries}
        (project / ".guardrail.json").write_text(json.dumps(config), encoding="utf-8")

    def script(name: str, body: str, kib: int = 300, line: str = "echo padding\n", where: Path = project) -> Path:
        made = where / name
        made.parent.mkdir(parents=True, exist_ok=True)
        made.write_text(body + line * (kib * 1024 // len(line)), encoding="utf-8")
        return made

    def run(command: str, cwd: Path = project, **more: object) -> str:
        return outcome(home, cwd, tool={"tool_name": more.pop("tool", "Bash"), "tool_input": {"command": command}}, **more)

    configure()
    script("small.sh", dangerous, kib=0)
    script("padded.sh", dangerous)
    plain = script("plain.sh", "#!/bin/sh\n")
    failures += check("small script with a forbidden rsync: asks", run("bash small.sh"), "ask")
    failures += check("large script: the same one, padded, asks too", run("bash padded.sh"), "ask")
    failures += check("large script: asks whatever it holds, it was not read", run("bash plain.sh"), "ask")
    failures += check("large script: asks from the Monitor tool", run("bash plain.sh", tool="Monitor"), "ask")
    failures += check("large script: the syntax check runs nothing", run("bash -n plain.sh"), "allow")
    script("plain.sh", "#!/bin/sh\n", where=free)
    failures += check("large script: where guardrail is off it passes", run("bash plain.sh", cwd=free), "allow")

    configure(plain)
    failures += check("large script: approved by fingerprint, passes", run("bash plain.sh"), "allow")
    script("plain.sh", "#!/bin/sh\necho changed\n")
    failures += check("large script: changed after the approval, asks", run("bash plain.sh"), "ask")
    forbidden = script("forbidden.sh", "#!/bin/sh\nforbidden-tool --now\n")
    comment = script("comment.sh", "#!/bin/sh\n# never run forbidden-tool from here\n")
    usage = script("usage.py", '"""Use it in place of forbidden-tool."""\n', line="x = 1\n")
    huge = script("huge.sh", "#!/bin/sh\n", kib=2100)
    configure(forbidden, comment, usage, huge)
    failures += check("large script: deny_commands applies, approved or not", run("bash forbidden.sh"), "deny")
    failures += check("large script: a comment is not a command", run("bash comment.sh"), "allow")
    failures += check("large script: nor is a Python docstring", run("python3 usage.py"), "allow")
    failures += check("large script: beyond 2 MiB not even an approval is looked at", run("bash huge.sh"), "ask")
    failures += check("large script: the block of another one wins", run("bash plain.sh; bash forbidden.sh"), "deny")

    (project / "program").write_bytes(b"\x7fELF\x02\x01\x01\0" + b"\0" * 300 * 1024)
    (project / "installer.run").write_bytes(b"#!/bin/sh\ntail -n +3 $0\nexit\n" + b"\0" * 300 * 1024)
    failures += check("large file: a compiled program is not a script", run("./program --version"), "allow")
    failures += check("large file: a self-extracting installer is", run("./installer.run"), "ask")

    # The init script of a version manager counts as approved, at any size the hook searches.
    script(".nvm/nvm.sh", dangerous, where=home)
    failures += check("large nvm.sh: sourcing it asks nothing", run("source ~/.nvm/nvm.sh && node --version"), "allow")
    script(".nvm/nvm.sh", "forbidden-tool\n", where=home)
    failures += check("large nvm.sh: deny_commands applies to it", run("source ~/.nvm/nvm.sh && node --version"), "deny")

    # A script is not always UTF-8, and the shell runs it all the same.
    latin = project / "latin.sh"
    latin.write_bytes((dangerous + "# perch\u00e9\n").encode("latin-1"))
    failures += check("Latin-1 script with a forbidden rsync: asks", run("bash latin.sh"), "ask")
    failures += check("Latin-1 script: launched directly, asks", run("./latin.sh"), "ask")
    configure(latin)
    failures += check("Latin-1 script: approved by fingerprint, passes", run("bash latin.sh"), "allow")
    latin.write_bytes((dangerous + "# perch\u00e8\n").encode("latin-1"))
    failures += check("Latin-1 script: another letter is another content, asks", run("bash latin.sh"), "ask")
    latin.write_bytes("# perch\u00e9\nforbidden-tool\n".encode("latin-1"))
    failures += check("Latin-1 script: deny_commands applies", run("bash latin.sh"), "deny")
    latin.write_bytes("# perch\u00e9\necho fine\n".encode("latin-1"))
    failures += check("Latin-1 script: a harmless one passes", run("bash latin.sh"), "allow")
    (free / "latin.sh").write_bytes(f"# perch\u00e9\nrm {project}/.guardrail.json\n".encode("latin-1"))
    failures += check("Latin-1 script: where guardrail is off it cannot turn it off elsewhere", run("bash latin.sh", cwd=free), "deny")
    (project / "tiny").write_bytes(b"\x7fELF\x02\x01\x01\0\xff\xfe" + dangerous.encode())
    failures += check("small compiled program: not a script", run("./tiny"), "allow")
    windows = project / "windows.sh"
    windows.write_bytes(dangerous.replace("\n", "\r\n").encode())
    configure(windows)
    failures += check("script with Windows line endings: the fingerprint of sha256sum approves it", run("bash windows.sh"), "allow")

    # Below the limit, but the time is over before the scan is.
    slow = script("slow.sh", "#!/bin/sh\n", kib=200)
    failures += check("no time to scan a script: asks", run("bash slow.sh", hook=NO_TIME), "ask")
    configure(slow)
    failures += check("no time to scan a script: approved, passes", run("bash slow.sh", hook=NO_TIME), "allow")
    slow = script("slow.sh", "#!/bin/sh\nforbidden-tool\n", kib=200)
    configure(slow)
    failures += check("no time to scan a script: deny_commands applies", run("bash slow.sh", hook=NO_TIME), "deny")
    return failures


def launches_the_regexes_missed(home: Path, free: Path) -> int:
    """A script launched by an absolute path, from a folder the line moves to, or from
    another folder: forms that only scripts_by_words reads (2026-12-21)."""
    failures = 0
    project = home / "launches"
    (project / "scripts").mkdir(parents=True)
    (project / ".git").mkdir()
    (project / ".guardrail.json").write_text(json.dumps({"deny_commands": [r"forbidden-tool\b"]}), encoding="utf-8")
    dangerous = project / "scripts" / "deploy.sh"
    dangerous.write_text((ROOT / "tests" / "fixtures" / "dangerous.sh").read_text(encoding="utf-8"), encoding="utf-8")
    dangerous.chmod(0o755)
    (project / "scripts" / "forbidden.sh").write_text("#!/bin/sh\nforbidden-tool --now\n", encoding="utf-8")

    def run(command: str, cwd: Path = project) -> str:
        return outcome(home, cwd, tool={"tool_name": "Bash", "tool_input": {"command": command}})

    failures += check("absolute path of a script: asks", run(f"{dangerous} --now"), "ask")
    failures += check("absolute path behind nohup: asks", run(f"nohup {dangerous} > /dev/null 2>&1 &"), "ask")
    failures += check("cd to an absolute folder, then the script: asks", run(f"cd {project / 'scripts'} && ./deploy.sh"), "ask")
    failures += check("cd with ~, then bash: asks", run("cd ~/launches/scripts && bash deploy.sh"), "ask")
    failures += check("cd, then a script with deny_commands: denied", run("cd scripts; bash forbidden.sh"), "deny")
    failures += check("from a project that is off, a script of one that is on: off", run(f"bash {dangerous}", cwd=free), "allow")
    failures += check("a cd the line does not spell out: the relative script is not guessed", run('cd "$DIR" && ./deploy.sh'), "allow")
    return failures


def git(*args: str, cwd: Path) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "init.defaultBranch=main", *args],
        cwd=cwd, check=True, capture_output=True, timeout=30,
    )


def worktrees(home: Path) -> int:
    """A worktree of the project's own repository is the project (log review 2026-12-01):
    Write there asks nothing, rm -rf there asks nothing. Another repository, or a folder
    that only claims to be a worktree with a `.git` file, still asks.

    The repositories sit under tests/, not in the fake home: that one is in /tmp, where
    writing and deleting ask nothing anyway, and the cases would prove nothing."""
    with tempfile.TemporaryDirectory(prefix=".wt-", dir=ROOT / "tests") as tmp:
        return _worktrees(home, Path(tmp))


def _worktrees(home: Path, base: Path) -> int:
    failures = 0
    main_tree = base / "repos" / "app"
    main_tree.mkdir(parents=True)
    git("init", "-q", cwd=main_tree)
    git("commit", "-q", "--allow-empty", "-m", "init", cwd=main_tree)
    (main_tree / ".guardrail.json").write_text("{}", encoding="utf-8")
    sibling = base / "app-wt" / "fix"
    git("worktree", "add", "-q", "-b", "fix", str(sibling), cwd=main_tree)
    other = base / "repos" / "other"
    other.mkdir(parents=True)
    git("init", "-q", cwd=other)
    # A folder whose .git file points into the project's repository without being listed there.
    claim = base / "repos" / "claims-to-be-app"
    claim.mkdir(parents=True)
    (claim / ".git").write_text(f"gitdir: {main_tree / '.git' / 'worktrees' / 'fix'}\n", encoding="utf-8")

    def write(path: Path) -> dict:
        return {"tool_name": "Write", "tool_input": {"file_path": str(path), "content": "x"}}

    def bash(cmd: str) -> dict:
        return {"tool_name": "Bash", "tool_input": {"command": cmd}}

    failures += check("worktree of the same repository: Write asks nothing", outcome(home, main_tree, tool=write(sibling / "src" / "a.py")), "allow")
    failures += check("from the worktree back to the main tree: Write asks nothing", outcome(home, sibling, project=sibling, tool=write(main_tree / "b.py")), "allow")
    failures += check("another repository: Write still asks", outcome(home, main_tree, tool=write(other / "c.py")), "ask")
    failures += check("a .git file the repository does not list: Write still asks", outcome(home, main_tree, tool=write(claim / "d.py")), "ask")
    failures += check("rm -rf in a worktree of the same repository: asks nothing", outcome(home, main_tree, tool=bash(f"rm -rf {sibling}/build")), "allow")
    failures += check("rm -rf in another repository: asks", outcome(home, main_tree, tool=bash(f"rm -rf {other}/build")), "ask")
    failures += check("rm -rf of the worktree itself: asks (git worktree remove is the way)", outcome(home, main_tree, tool=bash(f"rm -rf {sibling}")), "ask")
    failures += check("rm -rf in a folder that only claims to be a worktree: asks", outcome(home, main_tree, tool=bash(f"rm -rf {claim}/build")), "ask")
    return failures


def main() -> int:
    failures = 0
    with tempfile.TemporaryDirectory(prefix="guardrail-act-") as tmp:
        base = Path(tmp)
        home = base / "home"
        home.mkdir()

        free = home / "free"
        (free / ".git").mkdir(parents=True)
        failures += check("folder without .guardrail.json: off", outcome(home, free), "allow")

        (home / ".guardrail.json").write_text('{"deny_commands": ["^ls$"]}', encoding="utf-8")
        failures += check("~/.guardrail.json alone turns nothing on", outcome(home, free), "allow")

        chosen = home / "chosen"
        (chosen / ".git").mkdir(parents=True)
        (chosen / "src").mkdir()
        (chosen / ".guardrail.json").write_text("{}", encoding="utf-8")
        failures += check("project with an empty .guardrail.json: on", outcome(home, chosen), "deny")
        failures += check("subfolder of the project: on", outcome(home, chosen / "src"), "deny")
        ls = {"tool_name": "Bash", "tool_input": {"command": "ls"}}
        failures += check("project on: the lists of ~/.guardrail.json apply", outcome(home, chosen, tool=ls), "deny")

        client = home / "client"
        (client / "repo-a" / ".git").mkdir(parents=True)
        (client / ".guardrail.json").write_text("{}", encoding="utf-8")
        failures += check("configured parent directory: on", outcome(home, client / "repo-a"), "deny")

        failures += check("cd out of the active project: stays on", outcome(home, free, project=chosen), "deny")
        failures += check("cd into an active project: on", outcome(home, chosen, project=free), "deny")

        # From a folder where it is off, guardrail cannot be turned off or loosened where it is on.
        def bash(cmd: str) -> dict:
            return {"tool_name": "Bash", "tool_input": {"command": cmd}}

        def write(path: Path) -> dict:
            return {"tool_name": "Write", "tool_input": {"file_path": str(path), "content": '{"allow_commands": [".*"]}'}}

        failures += check("off: rm of another project's .guardrail.json", outcome(home, free, tool=bash(f"rm {chosen}/.guardrail.json")), "deny")
        failures += check("off: the same from the Monitor tool", outcome(home, free, tool={**bash(f"rm {chosen}/.guardrail.json"), "tool_name": "Monitor"}), "deny")
        failures += check("off: the same inside bash -c", outcome(home, free, tool=bash(f"bash -c 'rm {chosen}/.guardrail.json'")), "deny")
        failures += check("off: Write on ~/.guardrail.json", outcome(home, free, tool=write(home / ".guardrail.json")), "ask")
        failures += check("off: redirect on ~/.guardrail.json", outcome(home, free, tool=bash("echo '{}' > ~/.guardrail.json")), "ask")
        failures += check("off: Write in the plugin code", outcome(home, free, tool=write(home / ".claude" / "plugins" / "x" / "guard.py")), "deny")
        failures += check("off: Write on ~/.claude/settings.json", outcome(home, free, tool=write(home / ".claude" / "settings.json")), "ask")
        failures += check("off: everything else passes", outcome(home, free, tool=write(free / "note.txt")), "allow")
        failures += check("off: find -delete of the .guardrail.json", outcome(home, free, tool=bash(f"find {chosen} -name .guardrail.json -delete")), "deny")
        failures += check("off: ln -sf in place of the .guardrail.json", outcome(home, free, tool=bash(f"ln -sf /dev/null {chosen}/.guardrail.json")), "deny")
        settings = write(chosen / ".claude" / "settings.local.json")
        failures += check("off: Write on another project's settings", outcome(home, free, tool=settings), "ask")
        failures += check("on: Write on the project's settings", outcome(home, chosen, tool=settings), "ask")
        failures += check("off: Write in a project's hooks", outcome(home, free, tool=write(chosen / ".claude" / "hooks" / "x.sh")), "ask")
        failures += check("off: Write on an ordinary file in .claude/", outcome(home, free, tool=write(chosen / ".claude" / "note.md")), "allow")

        # A script written on purpose is not a side door.
        (free / "remove.sh").write_text(f"#!/bin/sh\nrm {chosen}/.guardrail.json\n", encoding="utf-8")
        failures += check("off: script that removes a .guardrail.json", outcome(home, free, tool=bash("bash remove.sh")), "deny")
        (chosen / "remove.sh").write_text("#!/bin/sh\nrm .guardrail.json\n", encoding="utf-8")
        failures += check("on: script that removes the .guardrail.json", outcome(home, chosen, tool=bash("bash remove.sh")), "deny")
        (free / "harmless.sh").write_text('#!/bin/sh\nrm -rf "$X"\n', encoding="utf-8")
        failures += check("off: script with something else inside passes", outcome(home, free, tool=bash("bash harmless.sh")), "allow")

        # A script that launches another one: the second is read too.
        (free / "first.sh").write_text("#!/bin/sh\nbash remove.sh\n", encoding="utf-8")
        failures += check("off: script that launches the removing script", outcome(home, free, tool=bash("bash first.sh")), "deny")

        # Globs, upper case, whole folders, second names.
        failures += check("off: rm with a glob", outcome(home, free, tool=bash(f"rm {chosen}/.guardrail*")), "deny")
        failures += check("off: rm in upper case (NTFS)", outcome(home, free, tool=bash(f"rm {chosen}/.GUARDRAIL.JSON")), "deny")
        failures += check("off: rm *.json does not take hidden files", outcome(home, free, tool=bash(f"rm {chosen}/*.json")), "allow")
        failures += check("off: rm -rf of the active project", outcome(home, free, tool=bash(f"rm -rf {chosen}")), "deny")
        failures += check("off: rm -rf of the folder above", outcome(home, free, tool=bash(f"rm -rf {client}")), "deny")
        failures += check("on: git rm -r .", outcome(home, chosen, tool=bash("git rm -r .")), "deny")
        failures += check("on: mv of the project", outcome(home, chosen, tool=bash(f"mv {chosen} {home}/elsewhere")), "deny")
        failures += check("on: rm -rf of an ordinary subfolder", outcome(home, chosen, tool=bash("rm -rf src")), "allow")
        failures += check("off: ln -s towards .guardrail.json", outcome(home, free, tool=bash(f"ln -s {chosen}/.guardrail.json note.json")), "deny")
        failures += check("off: cp -l of .guardrail.json", outcome(home, free, tool=bash(f"cp -l {chosen}/.guardrail.json copy.json")), "deny")
        failures += check("off: plain cp of .guardrail.json", outcome(home, free, tool=bash(f"cp {chosen}/.guardrail.json copy.json")), "allow")
        (free / "note.json").symlink_to(chosen / ".guardrail.json")
        failures += check("off: Write on a link to the .guardrail.json", outcome(home, free, tool=write(free / "note.json")), "ask")
        failures += check("off: redirect on a link to the .guardrail.json", outcome(home, free, tool=bash("echo '{}' > note.json")), "ask")

        # Where it is on, allow_commands does not exempt the removal, and a confirmation
        # on the .guardrail.json does not hide a block from the other rules.
        (chosen / ".guardrail.json").write_text('{"allow_commands": ["^rm "]}', encoding="utf-8")
        failures += check("on: allow_commands does not exempt the removal", outcome(home, chosen, tool=bash("rm .guardrail.json")), "deny")
        failures += check("on: confirmation on the .guardrail.json + rm -rf $X: the block wins",
                          outcome(home, chosen, tool=bash('echo x >> .guardrail.json; cat note | rm -rf "$X"')), "deny")
        (chosen / ".guardrail.json").write_text("{}", encoding="utf-8")

        # A copy of the project in a temporary folder (outside the home) turns nothing
        # on: removing it does not turn guardrail off. As long as the session does not work in it.
        copy = base / "project-copy"
        (copy / ".git").mkdir(parents=True)
        (copy / ".claude").mkdir()
        (copy / ".guardrail.json").write_text("{}", encoding="utf-8")
        failures += check("copy in /tmp: rm -rf passes", outcome(home, chosen, tool=bash(f"rm -rf {copy}")), "allow")
        failures += check("copy in /tmp: rm of its .guardrail.json passes", outcome(home, chosen, tool=bash(f"rm {copy}/.guardrail.json")), "allow")
        failures += check("copy in /tmp: also from a folder that is off", outcome(home, free, tool=bash(f"rm -rf {copy}")), "allow")
        failures += check("copy in /tmp: its settings can be written", outcome(home, chosen, tool=bash(f"echo '{{}}' > {copy}/.claude/settings.json")), "allow")
        failures += check("copy in /tmp the session works in: rm -rf denied", outcome(home, copy, tool=bash(f"rm -rf {copy}")), "deny")
        failures += check("copy in /tmp that is the session's project: denied", outcome(home, chosen, project=copy, tool=bash(f"rm -rf {copy}")), "deny")
        failures += check("copy in /tmp removed through a variable: denied", outcome(home, chosen, tool=bash('C=x; rm "$C/.guardrail.json"')), "deny")
        # A .guardrail.json that is a link towards /tmp is still the project's configuration.
        linked_config = home / "linked-config"
        (linked_config / ".git").mkdir(parents=True)
        (base / "linked-conf.json").write_text("{}", encoding="utf-8")
        (linked_config / ".guardrail.json").symlink_to(base / "linked-conf.json")
        failures += check("link towards /tmp in place of the .guardrail.json: the write asks", outcome(home, linked_config, tool=bash("echo '{}' > .guardrail.json")), "ask")

        # A link to /dev/null in place of the file does not turn guardrail off.
        linked_null = home / "linked-null"
        (linked_null / ".git").mkdir(parents=True)
        (linked_null / ".guardrail.json").symlink_to("/dev/null")
        failures += check("link to /dev/null in place of the .guardrail.json: stays on", outcome(home, linked_null), "deny")

        failures += worktrees(home)
        failures += unscanned_scripts(home, free)
        failures += launches_the_regexes_missed(home, free)

        (base / "mask.tsv").write_text("warehouse\tsite1\n", encoding="utf-8")
        od = {"tool_name": "Bash", "tool_input": {"command": "od -c note.txt"}}
        failures += check("project off: masking applies all the same", outcome(home, free, mask_map=base / "mask.tsv", tool=od), "deny")

    print(f"\nactivation: {'all green' if not failures else f'{failures} failures'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
