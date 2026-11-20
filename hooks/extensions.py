#!/usr/bin/env python3
"""Agent extensions (skills, plugins): what installs them, and which content was approved.

A skill or a plugin is text and code the agent will obey in every later session, on
every project of the machine. Installing one is therefore checked like running a
script: the approval is tied to the **content** (a fingerprint of the folder), never to
a name or to a URL, because what a URL serves tomorrow is not what was read today.

Three users of this module:

- `guard.py` asks `install_request` whether a Bash command installs an extension, and
  from where; a local folder passes only if its fingerprint is in `allow_extensions`
  of `~/.guardrail.json`, a remote source never passes (see `/guardrail:scan`);
- `session-start.py` asks `unapproved` which installed extensions are not approved:
  the only way to notice what was installed by hand, where no hook runs;
- `/guardrail:scan` uses the command line below to take the same fingerprint the
  hook will compute.

Standard library only, no processes, no network: it runs inside hooks with 10 s.

    python3 hooks/extensions.py fingerprint <folder>
    python3 hooks/extensions.py inventory
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

# Beyond these a folder is not fingerprinted: the answer is "too large", never a
# partial fingerprint that would approve what was not read.
MAX_FILES = 5000
MAX_BYTES = 64 * 1024 * 1024
# Not content of the extension: git's own store, and what a run leaves behind.
SKIPPED_DIRS = frozenset({".git", "__pycache__"})

# Launchers that download and run a package: `npx skills add …`.
RUNNERS = {"npx": 0, "bunx": 0, "pnpx": 0, "pnpm": 1, "yarn": 1, "npm": 1, "bun": 1}
RUNNER_SUBCOMMANDS = frozenset({"dlx", "exec", "x"})
RUNNER_VALUE_FLAGS = frozenset({"-p", "--package", "-c", "--call", "--registry", "--cache", "--userconfig"})
RUNNER_CALL_FLAGS = frozenset({"-c", "--call"})
# The installers of skills, by the base name of the package.
SKILLS_PACKAGES = frozenset({"skills", "add-skill", "openskills"})
SKILLS_INSTALL = frozenset({"add", "install", "i", "a", "update", "upgrade"})
CLAUDE_VALUE_FLAGS = frozenset({"--scope", "-s", "--settings", "--model", "--add-dir"})
OPAQUE = re.compile(r"[$`*?{}]|\(\)")
REMOTE = re.compile(r"^(?:[a-z][a-z0-9+.\-]*://|git@|[\w.\-]+@[\w.\-]+:|github:|gitlab:)", re.I)


def claude_home() -> Path:
    return Path.home() / ".claude"


# ---------------------------------------------------------------------------
# Fingerprint
# ---------------------------------------------------------------------------

def tree_fingerprint(root: Path, deadline: float | None = None) -> tuple[str | None, str]:
    """(sha256 of the folder's content, "") or (None, why it was not taken).

    Names, content and the executable bit of every file count. A link that stays inside
    the folder is recorded as a link; a folder with a link that leaves it gets no
    fingerprint at all, because what it would install is not all in the folder.
    """
    try:
        root = root.resolve()
    except (OSError, RuntimeError):
        return None, "path cannot be resolved"
    if not root.is_dir():
        return None, "not a folder"
    entries: list[tuple[str, Path]] = []
    total = 0
    for current, dirs, files in os.walk(root, followlinks=False):
        # Sorted in place: the walk, and therefore the fingerprint, does not depend
        # on the order the filesystem lists entries in.
        kept = []
        for name in sorted(dirs):
            if name in SKIPPED_DIRS:
                continue
            full = Path(current) / name
            # A link to a folder is listed among the dirs: recorded, never entered.
            if full.is_symlink():
                entries.append((os.path.relpath(full, root), full))
            else:
                kept.append(name)
        dirs[:] = kept
        for name in sorted(files):
            entries.append((os.path.relpath(Path(current) / name, root), Path(current) / name))
        if len(entries) > MAX_FILES:
            return None, f"more than {MAX_FILES} files"
        if deadline is not None and time.monotonic() > deadline:
            return None, "out of time"
    digest = hashlib.sha256()
    for relative, path in sorted(entries):
        digest.update(relative.encode("utf-8", "surrogateescape") + b"\0")
        try:
            if path.is_symlink():
                # A link inside the folder points to content that is fingerprinted anyway.
                # One that leaves it would make the installed extension depend on files
                # nobody read and that can change without the fingerprint noticing.
                real = path.resolve()
                if real != root and root not in real.parents:
                    return None, f"a link leaves the folder: {relative}"
                digest.update(b"L" + os.readlink(path).encode("utf-8", "surrogateescape") + b"\0")
                continue
            info = path.stat()
            total += info.st_size
            if total > MAX_BYTES:
                return None, f"more than {MAX_BYTES // (1024 * 1024)} MiB"
            digest.update(b"X" if info.st_mode & 0o111 else b"F")
            with open(path, "rb") as handle:
                while block := handle.read(1 << 20):
                    digest.update(hashlib.sha256(block).digest())
            digest.update(b"\0")
        except OSError:
            return None, f"unreadable: {relative}"
        if deadline is not None and time.monotonic() > deadline:
            return None, "out of time"
    return digest.hexdigest(), ""


# ---------------------------------------------------------------------------
# Approvals
# ---------------------------------------------------------------------------

def approved_fingerprints() -> set[str]:
    """The fingerprints in `allow_extensions` of the user's ~/.guardrail.json.

    Only the file in the home counts. An extension is installed for the whole machine,
    and a project's .guardrail.json arrives with the project: a cloned repo could
    otherwise approve the very skill it ships.
    """
    source = Path(os.environ.get("GUARDRAIL_CONFIG") or Path.home() / ".guardrail.json")
    try:
        with open(source, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return set()
    entries = data.get("allow_extensions") if isinstance(data, dict) else None
    found = set()
    for entry in entries if isinstance(entries, list) else []:
        value = entry.get("sha256") if isinstance(entry, dict) else None
        # Without a full fingerprint an entry approves nothing, as in allow_scripts.
        if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value):
            found.add(value)
    return found


# ---------------------------------------------------------------------------
# Install commands
# ---------------------------------------------------------------------------

def package_name(spec: str) -> str:
    """The base name of what a runner would execute: `skills` for `skills@latest`,
    `@scope/skills@1.2`, `github:vercel-labs/skills`, `npm:skills`, a Git URL ending
    in `/skills.git`. The version, the scope, the registry and the alias do not change
    which program runs."""
    spec = spec.strip().rstrip("/")
    if "#" in spec:
        spec = spec.split("#", 1)[0]
    at = spec.rfind("@")
    if at > 0 and "/" not in spec[at:] and ":" not in spec[at:]:
        spec = spec[:at]
    name = re.split(r"[/:]", spec)[-1]
    return name.removesuffix(".git").lower()


class Install:
    """What a command would install. `folder` is set only for a local source that
    can be fingerprinted now; otherwise `why` says what makes it unverifiable."""

    def __init__(self, what: str, source: str, folder: Path | None = None, why: str = "") -> None:
        self.what, self.source, self.folder, self.why = what, source, folder, why


def _local_folder(source: str, cwd: str) -> Path | None:
    if not source or OPAQUE.search(source) or REMOTE.match(source):
        return None
    explicit = source.startswith(("/", "./", "../", "~")) or source in (".", "..")
    path = Path(os.path.expanduser(source))
    if not path.is_absolute():
        path = Path(cwd or os.getcwd()) / path
    # `owner/repo` is a GitHub shorthand for these installers: it is local only if
    # written as a path, never because a folder with that name happens to exist.
    return path if explicit and path.is_dir() else None


def _source(what: str, source: str, cwd: str) -> Install:
    if not source:
        return Install(what, "", why="no source on the command line: the installer would choose or ask by itself")
    if OPAQUE.search(source):
        return Install(what, source, why="the source is built by the shell (variable, substitution or glob) and cannot be read here")
    folder = _local_folder(source, cwd)
    if folder is None:
        return Install(what, source, why="remote source: what it will serve at install time cannot be checked in advance")
    return Install(what, source, folder=folder)


def _positionals(args: list[str], value_flags: frozenset[str]) -> list[str]:
    found, skip = [], False
    for arg in args:
        if skip:
            skip = False
        elif arg == "--":
            continue
        elif arg.startswith("-"):
            skip = arg in value_flags
        else:
            found.append(arg)
    return found


def _marketplace_plugin(spec: str) -> Install:
    """`name@marketplace`: the folder the plugin would be copied from, if the
    marketplace is already on disk and keeps the plugin inside itself."""
    what = f"plugin {spec}"
    name, _, market = spec.partition("@")
    if not name or not market or OPAQUE.search(spec):
        return Install(what, spec, why="plugin without an explicit marketplace: which code it is cannot be told from the name")
    known = _read(claude_home() / "plugins" / "known_marketplaces.json").get(market)
    location = known.get("installLocation") if isinstance(known, dict) else None
    if not isinstance(location, str):
        return Install(what, spec, why=f"the marketplace {market!r} is not on this machine")
    base = Path(location)
    manifest = _read(base / ".claude-plugin" / "marketplace.json")
    for plugin in manifest.get("plugins") if isinstance(manifest.get("plugins"), list) else []:
        if isinstance(plugin, dict) and plugin.get("name") == name:
            source = plugin.get("source")
            if isinstance(source, str) and not REMOTE.match(source):
                root = str(manifest.get("metadata", {}).get("pluginRoot", "")) if isinstance(manifest.get("metadata"), dict) else ""
                folder = (base / root / source).resolve()
                if folder.is_dir() and (folder == base.resolve() or base.resolve() in folder.parents):
                    return Install(what, spec, folder=folder)
            return Install(what, spec, why="the marketplace fetches this plugin from another repository at install time")
    return Install(what, spec, why=f"the marketplace {market!r} lists no plugin with this name")


def _read(path: Path) -> dict:
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def skills_folder(path: Path) -> bool:
    """`path` is, or lies inside, a folder Claude Code loads skills from."""
    parts = path.parts
    return any(parts[i] == ".claude" and parts[i + 1] == "skills" for i in range(len(parts) - 1))


def runner_calls(tokens: list[str]) -> list[str]:
    """The shell strings of `npx -c '…'` / `npm exec --call '…'`: every one of them.

    Any `-c`/`--call` among the runner's arguments counts, wherever it stands. Telling
    the runner's own options from the package's would need the full list of the flags
    of npm, pnpm, yarn and bun that take a value, and one missing from it would hide
    the string (`npx --loglevel silent -c '…'`). Reading as a command a string that
    was a package's own `-c` value costs nothing unless it spells an install."""
    if not tokens or os.path.basename(tokens[0]) not in RUNNERS:
        return []
    args = tokens[1:]
    if RUNNERS[os.path.basename(tokens[0])]:
        if not args or args[0] not in RUNNER_SUBCOMMANDS:
            return []
        args = args[1:]
    found = []
    for index, arg in enumerate(args):
        flag, _, inline = arg.partition("=")
        if flag in RUNNER_CALL_FLAGS:
            found.append(inline if inline else (args[index + 1] if index + 1 < len(args) else ""))
    return found


def install_request(tokens: list[str], cwd: str = "", cwd_known: bool = True) -> Install | None:
    """The extension install in a command already split into tokens and stripped of
    `sudo`, `env` and the like; None if the command installs none. `cwd_known` is
    false after a `cd` whose target could not be read."""
    if not tokens:
        return None
    program = os.path.basename(tokens[0])
    args = tokens[1:]

    if program in RUNNERS:
        if RUNNERS[program]:
            if not args or args[0] not in RUNNER_SUBCOMMANDS:
                return None
            args = args[1:]
        # A `-c '…'` string is judged apart, as a shell string (`runner_calls`); the
        # command is read here as well, in case the `-c` belonged to the package.
        rest = _positionals(args, RUNNER_VALUE_FLAGS)
        if not rest:
            return None
        program, args = rest[0], args[args.index(rest[0]) + 1:]
        if OPAQUE.search(program):
            words = _positionals(args, frozenset())
            if words and words[0] in SKILLS_INSTALL:
                return Install("package", program, why="the package the runner would execute is built by the shell and cannot be read here, and it is asked to add, install or update something")
            return None
        program = package_name(program)
    if program in SKILLS_PACKAGES:
        words = _positionals(args, frozenset({"--skill", "-s", "--agent", "-a"}))
        if not words or words[0] not in SKILLS_INSTALL:
            return None
        if words[0] in ("update", "upgrade"):
            return Install("skills update", " ".join(words[1:]), why="an update replaces installed skills with whatever their sources serve now")
        return _source("skill", words[1] if len(words) > 1 else "", cwd)

    if program == "claude":
        words = _positionals(args, CLAUDE_VALUE_FLAGS)
        if len(words) < 2 or words[0] not in ("plugin", "plugins"):
            return None
        if words[1] in ("install", "i"):
            return _marketplace_plugin(words[2] if len(words) > 2 else "")
        if words[1] == "update":
            return Install("plugin update", " ".join(words[2:]), why="an update replaces the plugin with whatever its marketplace serves now")
        if words[1] == "marketplace" and len(words) > 2 and words[2] in ("add", "update"):
            if words[2] == "update":
                return Install("marketplace update", " ".join(words[3:]), why="an update replaces the marketplace with whatever its repository serves now")
            return _source("marketplace", words[3] if len(words) > 3 else "", cwd)
        return None

    if program == "git" and "clone" in args:
        # `git -C <dir> clone`: the clone lands relative to <dir>, not to the cwd.
        before = args[:args.index("clone")]
        for index, arg in enumerate(before[:-1]):
            if arg == "-C":
                if OPAQUE.search(before[index + 1]):
                    cwd_known = False
                    continue
                moved = Path(os.path.expanduser(before[index + 1]))
                cwd = str(moved if moved.is_absolute() else Path(cwd or os.getcwd()) / moved)
        words = _positionals(args[args.index("clone") + 1:], frozenset({"-b", "--branch", "--depth", "-o", "--origin", "-c", "--config", "--reference", "--separate-git-dir", "-j", "--jobs", "--filter"}))
        if not words:
            return None
        target = Path(os.path.expanduser(words[1])) if len(words) > 1 else Path(cwd or os.getcwd()) / Path(words[0].rstrip("/")).name.removesuffix(".git")
        if not target.is_absolute():
            target = Path(cwd or os.getcwd()) / target
        if len(words) > 1 and OPAQUE.search(words[1]):
            return None
        if not cwd_known and not (len(words) > 1 and Path(os.path.expanduser(words[1])).is_absolute()):
            return Install("clone", words[0], why="it follows a cd to a folder built by the shell, so where it lands cannot be read here; give the clone an absolute destination")
        if skills_folder(Path(os.path.normpath(target))):
            return Install("skill", words[0], why="a clone straight into a skills folder installs whatever the repository serves now")
    return None


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------

def installed(exclude: Path | None = None) -> list[tuple[str, str, Path]]:
    """[(kind, name, folder)] of the user-level skills and of the installed plugins.

    Project skills (`<repo>/.claude/skills`) stay out: they arrive with the code and
    are reviewed with it. `exclude` is the plugin that is running this very check.
    """
    found: list[tuple[str, str, Path]] = []
    skills = claude_home() / "skills"
    try:
        names = sorted(os.listdir(skills))
    except OSError:
        names = []
    for name in names:
        folder = skills / name
        if folder.is_dir() and not name.startswith("."):
            found.append(("skill", name, folder))
    plugins = _read(claude_home() / "plugins" / "installed_plugins.json").get("plugins")
    for name in sorted(plugins) if isinstance(plugins, dict) else []:
        for record in plugins[name] if isinstance(plugins[name], list) else []:
            path = record.get("installPath") if isinstance(record, dict) else None
            if isinstance(path, str) and Path(path).is_dir():
                found.append(("plugin", name, Path(path)))
    if exclude is not None:
        try:
            own = exclude.resolve()
            found = [item for item in found if item[2].resolve() != own]
        except (OSError, RuntimeError):
            pass
    return found


def unapproved(exclude: Path | None = None, seconds: float = 4.0) -> list[tuple[str, str, str]]:
    """[(kind, name, fingerprint or "")] of the installed extensions whose content is
    not approved. "" means the fingerprint could not be taken (too large, unreadable).
    What does not fit in `seconds` is left out: it is seen at the next session."""
    allowed = approved_fingerprints()
    deadline = time.monotonic() + seconds
    missing = []
    for kind, name, folder in installed(exclude):
        fingerprint, why = tree_fingerprint(folder, deadline)
        if why == "out of time":
            break
        if fingerprint is None or fingerprint not in allowed:
            missing.append((kind, name, fingerprint or ""))
    return missing


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[1] == "fingerprint":
        fingerprint, why = tree_fingerprint(Path(os.path.expanduser(argv[2])))
        if fingerprint is None:
            print(f"no fingerprint: {why}", file=sys.stderr)
            return 1
        print(fingerprint)
        return 0
    if len(argv) == 2 and argv[1] == "inventory":
        allowed = approved_fingerprints()
        for kind, name, folder in installed():
            fingerprint, why = tree_fingerprint(folder)
            status = "approved" if fingerprint in allowed else "not approved" if fingerprint else f"no fingerprint ({why})"
            print(f"{status}\t{kind}\t{name}\t{fingerprint or '-'}\t{folder}")
        return 0
    print(__doc__.strip().splitlines()[-2].strip(), file=sys.stderr)
    print(__doc__.strip().splitlines()[-1].strip(), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
