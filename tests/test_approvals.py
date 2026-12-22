#!/usr/bin/env python3
"""The memory of the confirmations (hooks/approvals.py), from the hook that asks to the one
that sees the call run. Usage: python3 tests/test_approvals.py"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HOOKS = Path(__file__).resolve().parent.parent / "hooks"


class Session:
    def __init__(self, home: Path, name: str = "s1", mode: str = "auto"):
        self.name, self.mode, self.cwd, self.calls = name, mode, home / "project", 0
        self.env = dict(os.environ, HOME=str(home), GUARDRAIL_LOG=str(home / "log.jsonl"), GUARDRAIL_MASK_MAP=str(home / "no-map.tsv"))
        for key in ("GUARDRAIL_CONFIG", "GUARDRAIL_DISABLE", "CLAUDE_PROJECT_DIR"):
            self.env.pop(key, None)

    def hook(self, args: list, payload: dict) -> str:
        done = subprocess.run([sys.executable, *map(str, args)], input=json.dumps(payload), capture_output=True, text=True,
                              env=self.env, timeout=20, check=False)
        if done.returncode or done.stderr:
            raise AssertionError(f"{args}: exit {done.returncode} {done.stderr[:300]}")
        return done.stdout.strip()

    def call(self, tool_input, answer: str = "", tool: str = "Bash") -> str:
        """What guard.py says of the call. `answer`: "yes" (the call runs), or nothing: the
        person refused, and no other hook hears of it."""
        self.calls += 1
        given = {"command": tool_input} if isinstance(tool_input, str) else tool_input
        payload = {"session_id": self.name, "tool_use_id": f"toolu_{self.calls}", "permission_mode": self.mode,
                   "cwd": str(self.cwd), "tool_name": tool, "tool_input": given}
        out = self.hook([HOOKS / "guard.py"], payload)
        if answer == "yes":
            self.hook([HOOKS / "mask.py", "output"], {**payload, "tool_response": {"stdout": ""}})
        return json.loads(out)["hookSpecificOutput"].get("permissionDecision", "allow") if out else "allow"


def main() -> int:
    failures = 0

    def check(name: str, got: str, expected: str) -> None:
        nonlocal failures
        failures += got != expected
        print(f"{'ok  ' if got == expected else 'FAIL'}  expected={expected:<5} got={got:<5}  {name}")

    # Not in /tmp: a write there is never outside the project.
    with tempfile.TemporaryDirectory(prefix=".approvals-test-", dir=HOOKS.parent) as tmp:
        home = Path(tmp)
        project = home / "project"
        (project / ".git").mkdir(parents=True)
        config = project / ".guardrail.json"
        config.write_text('{"ask_commands": ["promote"], "deny_commands": ["forbidden-tool"]}', encoding="utf-8")
        other = home / "other"
        (other / "sub").mkdir(parents=True)
        s = Session(home)

        def write(path: str, answer: str = "", session: Session = s) -> str:
            return session.call({"file_path": str(home / path), "content": "x"}, answer, "Write")

        check("the first time it asks", write("other/a.txt"), "ask")
        check("refused: it asks again", write("other/a.txt", "yes"), "ask")
        check("after a yes the same file passes", write("other/a.txt"), "allow")
        check("another file of that folder too", write("other/b.txt"), "allow")
        check("with the other tools too", s.call({"file_path": str(other / "b.txt"), "old_string": "a", "new_string": "b"}, tool="Edit"), "allow")
        check("not one in a folder below", write("other/sub/c.txt"), "ask")
        check("nor a secret in that folder", write("other/.env", "yes"), "ask")
        check("  also after a yes", write("other/.env"), "ask")
        check("nor the settings of Claude Code", write("other/.claude/settings.json", "yes"), "ask")
        check("  also after a yes", write("other/.claude/settings.json"), "ask")
        check("nor a private key", write("other/id_rsa"), "deny")
        check("another session asks", write("other/a.txt", session=Session(home, "s2")), "ask")
        (home / ".ssh").mkdir()
        (other / "cfg").symlink_to(home / ".ssh" / "config")
        check("a link in that folder leads elsewhere: it asks", write("other/cfg", "yes"), "ask")
        check("  also after a yes", write("other/cfg"), "ask")
        (home / "link").symlink_to(other / "sub")
        check("through a linked folder", write("link/c.txt", "yes"), "ask")
        check("  the yes is for the real one", write("other/sub/d.txt"), "allow")
        check("a file in the home", write("notes.txt", "yes"), "ask")
        check("  the same passes", write("notes.txt"), "allow")
        check("  another one asks", write("Makefile"), "ask")

        # Every one of these was remembered in the first draft, or could be taken for one
        # that was (review of 2026-12-22): (what got the yes, what then passed).
        (project / "clean.sh").write_text('#!/bin/sh\nrm -rf "$1"\n', encoding="utf-8")
        (project / "restart.sh").write_text('#!/bin/sh\nsudo systemctl restart "app-$1"\n', encoding="utf-8")
        never = [
            ("sudo systemctl restart nginx", "sudo systemctl restart nginx"),
            ("sudo -u www-data php artisan cache:warm", "sudo php artisan cache:warm"),
            ("cd /srv/staging && sudo docker compose up -d", "cd /srv/production && sudo docker compose up -d"),
            ("sudo APP_ENV=staging ./migrate", "sudo APP_ENV=production ./migrate"),
            ("DOCKER_HOST=ssh://staging sudo -E docker compose up -d", "DOCKER_HOST=ssh://prod sudo -E docker compose up -d"),
            ("sudo -u postgres psql < seed.sql", "sudo -u postgres psql < other.sql"),
            ("ssh h sudo bash -s < a.sh", "ssh h sudo bash -s < b.sh"),
            ("bash clean.sh build", "bash clean.sh /home/x"),
            ("bash restart.sh staging", "bash restart.sh production"),
            ("./promote now", "./promote now"),
            ("git branch -D x", "git branch -D x"),
            ('rm "$F"', 'rm "$F"'),
        ]
        for first, second in never:
            s.call(first, "yes")
            check(f"never remembered: {first} -> {second}", s.call(second), "ask")
        check("a block stays a block", s.call("git push --force", "yes"), "deny")

        for mode in ("bypassPermissions", "dontAsk"):
            quiet = Session(home, f"mode-{mode}", mode)
            write("other/a.txt", "yes", quiet)
            check(f"in {mode} nobody was asked: not noted", write("other/a.txt", session=quiet), "ask")

        store = home / ".claude" / "guardrail.approvals"
        noted = store / "s1.json"
        check("only hashes are written", "clear" if "other" in noted.read_text(encoding="utf-8") else "hash", "hash")
        check("the agent may not write there", s.call({"file_path": str(noted), "content": "{}"}, tool="Write"), "deny")
        check("nor from the shell", s.call(f"echo '{{}}' > {noted}"), "deny")
        check("nor run the hook that notes a yes", s.call(f"python3 {HOOKS}/mask.py output < x.json"), "deny")
        check("reading the code of the hook is free", s.call("grep -n def hooks/approvals.py"), "allow")
        data = json.loads(noted.read_text(encoding="utf-8"))
        noted.write_text(json.dumps({**data, "approved": {k: time.time() - 7300 for k in data["approved"]}}), encoding="utf-8")
        check("after two hours it asks", write("other/a.txt"), "ask")
        noted.write_text("not json", encoding="utf-8")
        check("a broken file: it asks, and starts again", write("other/a.txt", "yes"), "ask")
        check("  and remembers", write("other/a.txt"), "allow")
        check("a session name that is a path is not one", write("other/a.txt", "yes", Session(home, "../x")), "ask")
        config.write_text('{"remember_approvals": false}', encoding="utf-8")
        check("turned off in the project", write("other/a.txt"), "ask")
        verdicts = [json.loads(line)["verdict"] for line in (home / "log.jsonl").read_text(encoding="utf-8").splitlines()]
        check("what was not asked is in the log", "yes" if "remembered" in verdicts else "no", "yes")
    print(f"\n{failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
