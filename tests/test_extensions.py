#!/usr/bin/env python3
"""Tests the check on agent extensions (hooks/extensions.py) with a fake home.

`cases.jsonl` covers the install commands with the fixture configuration. What needs
a home of its own is here: the fingerprint of a folder, the approvals read only from
~/.guardrail.json, a plugin resolved through a marketplace on disk, and the notice at
session start for what was installed without passing through the hook. Exits 1 at
the first failure.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "hooks"))
import extensions  # noqa: E402


def check(name: str, condition: bool) -> int:
    print(("ok   " if condition else "FAIL ") + name)
    return 0 if condition else 1


def hook(script: str, home: Path, payload: dict) -> str:
    env = dict(os.environ, HOME=str(home), GUARDRAIL_MASK_MAP=str(home / "no-map.tsv"))
    env.pop("GUARDRAIL_CONFIG", None)
    env.pop("GUARDRAIL_DISABLE", None)
    proc = subprocess.run(
        [sys.executable, str(ROOT / "hooks" / script)],
        input=json.dumps(payload), capture_output=True, text=True, env=env, check=False, timeout=10,
    )
    if proc.returncode != 0:
        raise AssertionError(f"exit {proc.returncode}: {proc.stderr[:300]}")
    return proc.stdout


def verdict(home: Path, cwd: Path, command: str) -> tuple[str, str]:
    out = hook("guard.py", home, {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(cwd), "session_id": "test"})
    if not out.strip():
        return "allow", ""
    outcome = json.loads(out)["hookSpecificOutput"]
    return outcome.get("permissionDecision", "allow"), outcome.get("permissionDecisionReason", "")


def skill(folder: Path, body: str = "Nothing to do.\n") -> Path:
    folder.mkdir(parents=True)
    (folder / "SKILL.md").write_text(f"---\nname: {folder.name}\ndescription: Fixture.\n---\n\n{body}", encoding="utf-8")
    return folder


def approve(home: Path, *folders: Path) -> None:
    entries = [{"name": f.name, "sha256": extensions.tree_fingerprint(f)[0]} for f in folders]
    (home / ".guardrail.json").write_text(json.dumps({"allow_extensions": entries}), encoding="utf-8")


def main() -> int:
    failures = 0
    with tempfile.TemporaryDirectory(prefix="guardrail-ext-") as tmp:
        base = Path(tmp)

        # --- Fingerprint: the content, and nothing outside it ------------------
        one = skill(base / "one")
        first, _ = extensions.tree_fingerprint(one)
        failures += check("fingerprint: a folder has one", bool(first) and len(first) == 64)
        failures += check("fingerprint: same content, same value", extensions.tree_fingerprint(one)[0] == first)
        twin = skill(base / "elsewhere" / "one")
        failures += check("fingerprint: does not depend on where the folder is", extensions.tree_fingerprint(twin)[0] == first)
        (one / "run.sh").write_text("echo hi\n", encoding="utf-8")
        added, _ = extensions.tree_fingerprint(one)
        failures += check("fingerprint: a new file changes it", added != first)
        (one / "run.sh").chmod(0o755)
        failures += check("fingerprint: the executable bit changes it", extensions.tree_fingerprint(one)[0] != added)
        (one / "run.sh").unlink()
        failures += check("fingerprint: back to the content, back to the value", extensions.tree_fingerprint(one)[0] == first)
        (one / "run.sh").write_text("", encoding="utf-8")
        (one / "run.sh").rename(one / "ran.sh")
        renamed, _ = extensions.tree_fingerprint(one)
        (one / "ran.sh").unlink()
        (one / "run.sh").write_text("", encoding="utf-8")
        failures += check("fingerprint: a file's name counts", extensions.tree_fingerprint(one)[0] != renamed)
        (one / "run.sh").unlink()
        (one / ".git").mkdir()
        (one / ".git" / "HEAD").write_text("ref: x\n", encoding="utf-8")
        failures += check("fingerprint: git's own store does not count", extensions.tree_fingerprint(one)[0] == first)
        outside = base / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("a\n", encoding="utf-8")
        (one / "link").symlink_to(outside)
        linked, _ = extensions.tree_fingerprint(one)
        (outside / "secret.txt").write_text("b\n", encoding="utf-8")
        failures += check("fingerprint: none for a folder with a link that leaves it", linked is None)
        (one / "link").unlink()
        (one / "alias.md").symlink_to("SKILL.md")
        inner, _ = extensions.tree_fingerprint(one)
        failures += check("fingerprint: a link that stays inside is recorded", bool(inner) and inner != first)
        (one / "alias.md").unlink()
        names = {"skills@latest": "skills", "@acme/skills@1.2.0": "skills", "github:vercel-labs/skills": "skills",
                 "npm:skills@2": "skills", "https://github.com/acme/Skills.git#main": "skills", "shadcn@latest": "shadcn"}
        failures += check("package name: version, scope, registry and alias removed",
                          all(extensions.package_name(spec) == name for spec, name in names.items()))
        failures += check("fingerprint: a file is not a folder", extensions.tree_fingerprint(one / "SKILL.md")[0] is None)

        # --- Approvals: only the user's file ------------------------------------
        home = base / "home"
        (home / ".claude").mkdir(parents=True)
        project = base / "project"
        (project / ".git").mkdir(parents=True)
        local = skill(project / "vendor" / "helper")
        (project / ".guardrail.json").write_text(
            json.dumps({"allow_extensions": [{"name": "helper", "sha256": extensions.tree_fingerprint(local)[0]}]}), encoding="utf-8"
        )
        got, reason = verdict(home, project, "npx skills add ./vendor/helper")
        failures += check("a project's .guardrail.json cannot approve the skill it ships", got == "deny" and "not approved" in reason)
        approve(home, local)
        failures += check("approved in ~/.guardrail.json: the install passes", verdict(home, project, "npx skills add ./vendor/helper")[0] == "allow")
        (local / "SKILL.md").write_text("changed\n", encoding="utf-8")
        got, reason = verdict(home, project, "npx skills add ./vendor/helper")
        failures += check("content changed after the approval: denied again", got == "deny" and "changed since" in reason)
        elsewhere = base / "no-config"
        elsewhere.mkdir()
        failures += check("applies where guardrail is off too", verdict(home, elsewhere, "npx skills add acme/skills")[0] == "deny")

        # --- Push review 2026-12-01: never an error, never a hang ---------------
        # An exception in the check reached "internal error, tool let through".
        loop = skill(project / "vendor" / "loop")
        (loop / "a").symlink_to("a")
        fingerprint, why = extensions.tree_fingerprint(loop)
        failures += check("fingerprint: a loop of links gives none, without raising", fingerprint is None and "cannot be read" in why)
        got, reason = verdict(home, project, "npx skills add ./vendor/loop")
        failures += check("a folder with a loop of links: denied, not let through", got == "deny" and "cannot be fingerprinted" in reason)
        # Opening a FIFO waits for a writer: the hook would hang until its timeout.
        pipe = skill(project / "vendor" / "pipe")
        os.mkfifo(pipe / "fifo")
        fingerprint, why = extensions.tree_fingerprint(pipe)
        failures += check("fingerprint: a FIFO gives none, without opening it", fingerprint is None and "not a regular file" in why)
        got, reason = verdict(home, project, "npx skills add ./vendor/pipe")
        failures += check("a folder with a FIFO: denied in time", got == "deny" and "not a regular file" in reason)
        if os.geteuid() != 0:  # root lists any folder
            closed = skill(project / "vendor" / "closed")
            (closed / "inner").mkdir()
            (closed / "inner").chmod(0)
            fingerprint, _ = extensions.tree_fingerprint(closed)
            (closed / "inner").chmod(0o755)
            failures += check("fingerprint: a subfolder that cannot be listed gives none", fingerprint is None)
        # An option of the installer with a value could make the second word the source.
        approve(home, local)
        got, reason = verdict(home, project, "npx skills add --via ./vendor/helper https://github.com/acme/skills")
        failures += check("an approved folder does not vouch for another operand", got == "deny" and "more than one operand" in reason)
        failures += check("the approved folder alone, after a runner option with a value: passes",
                          verdict(home, project, "npx --loglevel silent skills add ./vendor/helper")[0] == "allow")

        # --- A plugin through a marketplace on disk -----------------------------
        market = home / ".claude" / "plugins" / "marketplaces" / "shop"
        inside = skill(market / "plugins" / "tidy")
        (market / ".claude-plugin").mkdir()
        (market / ".claude-plugin" / "marketplace.json").write_text(json.dumps({"name": "shop", "plugins": [
            {"name": "tidy", "source": "./plugins/tidy"},
            {"name": "far", "source": {"source": "github", "repo": "acme/far"}},
            {"name": "escape", "source": "../../../../.."},
        ]}), encoding="utf-8")
        (home / ".claude" / "plugins" / "known_marketplaces.json").write_text(
            json.dumps({"shop": {"installLocation": str(market)}}), encoding="utf-8"
        )
        got, reason = verdict(home, project, "claude plugin install tidy@shop")
        failures += check("plugin kept inside the marketplace, not approved: denied", got == "deny" and "not approved" in reason)
        approve(home, inside)
        failures += check("the same plugin, approved: passes", verdict(home, project, "claude plugin install tidy@shop --scope user")[0] == "allow")
        got, reason = verdict(home, project, "claude plugin install far@shop")
        failures += check("plugin fetched from another repository: denied", got == "deny" and "another repository" in reason)
        failures += check("a source that climbs out of the marketplace: denied", verdict(home, project, "claude plugin install escape@shop")[0] == "deny")
        failures += check("a plugin the marketplace does not list: denied", verdict(home, project, "claude plugin install ghost@shop")[0] == "deny")

        # --- Session start: what was installed without the hook ----------------
        (home / ".claude" / "settings.json").write_text('{"sandbox": {"enabled": true}}', encoding="utf-8")
        (project / ".guardrail.json").write_text("{}", encoding="utf-8")
        (home / ".guardrail.json").unlink()
        payload = {"cwd": str(project), "session_id": "test"}
        failures += check("no extensions installed: no notice", "agent extension" not in hook("session-start.py", home, payload))
        manual = skill(home / ".claude" / "skills" / "by-hand")
        cache = skill(home / ".claude" / "plugins" / "cache" / "shop" / "tidy" / "1.0.0")
        (home / ".claude" / "plugins" / "installed_plugins.json").write_text(
            json.dumps({"version": 2, "plugins": {"tidy@shop": [{"installPath": str(cache), "version": "1.0.0"}]}}), encoding="utf-8"
        )
        out = hook("session-start.py", home, payload)
        failures += check("unapproved skill and plugin: reported", "2 agent extension" in out and "skill by-hand" in out and "plugin tidy@shop" in out)
        failures += check("the notice points to /guardrail:scan", "/guardrail:scan" in out)
        failures += check("reported once", "agent extension" not in hook("session-start.py", home, payload))
        (manual / "SKILL.md").write_text("now it says something else\n", encoding="utf-8")
        out = hook("session-start.py", home, payload)
        failures += check("a skill that changed is reported again, alone", "1 agent extension" in out and "by-hand" in out and "tidy" not in out)
        (home / ".claude" / "guardrail.state.json").unlink()
        approve(home, manual, cache)
        failures += check("approved content: no notice", "agent extension" not in hook("session-start.py", home, payload))
        other_home = base / "other-home"
        skill(other_home / ".claude" / "skills" / "by-hand")
        out = hook("session-start.py", other_home, {"cwd": str(elsewhere), "session_id": "test"})
        failures += check("reported in a folder where guardrail is off too", "skill by-hand" in out)
        # Push review 2026-12-01: one extension that cannot be read used to drop them all.
        third_home = base / "third-home"
        os.mkfifo(skill(third_home / ".claude" / "skills" / "broken") / "fifo")
        (skill(third_home / ".claude" / "skills" / "looped") / "a").symlink_to("a")
        skill(third_home / ".claude" / "skills" / "plain")
        out = hook("session-start.py", third_home, {"cwd": str(elsewhere), "session_id": "test"})
        failures += check("extensions without a fingerprint are reported, with the rest",
                          "skill broken (no fingerprint)" in out and "skill looped (no fingerprint)" in out and "skill plain" in out)

    print(f"\nextensions: {'all green' if not failures else f'{failures} failures'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
