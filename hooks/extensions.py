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
import stat
import sys
import time
from pathlib import Path

# Beyond these a folder is not fingerprinted: the answer is "too large", never a
# partial fingerprint that would approve what was not read.
MAX_FILES = 5000
MAX_BYTES = 64 * 1024 * 1024
# Not content of the extension: git's own store, and what a run leaves behind.
SKIPPED_DIRS = frozenset({".git", "__pycache__"})
# Claude Code keeps one marker per running session, named by its process id, in
# `.in_use/` at the root of an installed plugin. With it in the fingerprint an installed
# plugin never matched the copy that was scanned, and its value changed with every
# session (2026-12-02: jev-hooks 0.24.4 differed from an export of its commit by this
# folder alone). It is left out only of an installed plugin, only at its root, and only
# while it holds nothing but such markers: anything else in it is content again.
# What is left out is not fingerprinted, so a marker is recognized by its content and
# not by its name: `{"pid":<the file's name>,"procStart":"<digits>"}`, written exactly
# as a serializer writes it, with values that are numbers or short words without any
# character a shell or an interpreter would act on. A few of them at most: the check
# reads them all, and a folder of thousands is content for the walk and its limits.
IN_USE_DIR = ".in_use"
IN_USE_MARKERS = 64
IN_USE_MARKER_BYTES = 256
IN_USE_NAME = re.compile(r"[1-9][0-9]{0,9}\Z")
IN_USE_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,31}\Z")
IN_USE_TEXT = re.compile(r"[0-9A-Za-z:.+\-]{0,64}\Z")

# Where Claude Code keeps what it downloads from the claude.ai account: one folder per
# account in `~/.claude/skills/synced` and `~/.claude/plugins/synced`, and in it one
# folder per extension, beside files of its own (a manifest, the time of the last sync)
# that are rewritten at every sync. The name is reserved: Claude Code loads no skill
# written by hand there.
SYNCED = "synced"
PLUGIN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-]{0,63}\Z")

# Launchers that download and run a package: `npx skills add …`.
RUNNERS = {"npx": 0, "bunx": 0, "pnpx": 0, "pnpm": 1, "yarn": 1, "npm": 1, "bun": 1}
RUNNER_SUBCOMMANDS = frozenset({"dlx", "exec", "x"})
RUNNER_CALL_FLAGS = frozenset({"-c", "--call"})
# The installers of skills, by the base name of the package.
SKILLS_PACKAGES = frozenset({"skills", "add-skill", "openskills"})
SKILLS_INSTALL = frozenset({"add", "install", "i", "a", "update", "upgrade"})
# Installers whose first word is already the source: `npx add-skill <owner/repo>`.
VERBLESS_INSTALLERS = frozenset({"add-skill"})
CLAUDE_VALUE_FLAGS = frozenset({"--scope", "-s", "--settings", "--model", "--add-dir"})
OPAQUE = re.compile(r"[$`*?{}]|\(\)")
# `2>&1`, `>&2`, `2>&-`, and the `2>` that is left when the line is split at the `&`.
FD_DUPLICATION = re.compile(r"\d*(?:>>?|<)&?(?:\d+|-)?")
REMOTE = re.compile(r"^(?:[a-z][a-z0-9+.\-]*://|git@|[\w.\-]+@[\w.\-]+:|github:|gitlab:)", re.I)


def claude_home() -> Path:
    return Path.home() / ".claude"


# ---------------------------------------------------------------------------
# Fingerprint
# ---------------------------------------------------------------------------

def tree_fingerprint(root: Path, deadline: float | None = None, installed_plugin: bool = False) -> tuple[str | None, str]:
    """(sha256 of the folder's content, "") or (None, why it was not taken).

    `installed_plugin` leaves out the session markers Claude Code adds to a plugin it
    installed (`IN_USE_DIR`), so that the value is the one of the copy that was scanned.
    A source is always fingerprinted whole: one that ships such a folder does not match
    after the install, and is reported.

    Names, content and the executable bit of every file count. A link that stays inside
    the folder is recorded as a link; a folder with a link that leaves it gets no
    fingerprint at all, because what it would install is not all in the folder.

    It never raises. An exception would reach the hook's "internal error, tool let
    through": a loop of links in the folder (`a -> a`) let any install pass
    (security review of the push, 2026-12-01).
    """
    try:
        return _tree_fingerprint(root, deadline, installed_plugin)
    except (OSError, RuntimeError, ValueError) as exc:
        return None, f"cannot be read ({type(exc).__name__})"


def _fail(error: OSError) -> None:
    raise error


def _session_marker(path: Path, name: str) -> bool:
    """Whether the file is one marker, by its content (see `IN_USE_DIR`)."""
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o111 or info.st_size > IN_USE_MARKER_BYTES:
            return False
        raw = handle.read(IN_USE_MARKER_BYTES + 1)
    if len(raw) > IN_USE_MARKER_BYTES:
        return False
    try:
        text = raw.decode("ascii")
        data = json.loads(text)
    except ValueError:
        return False
    if not isinstance(data, dict) or type(data.get("pid")) is not int or str(data["pid"]) != name:
        return False
    for key, value in data.items():
        if not IN_USE_KEY.match(key):
            return False
        if type(value) is not int and not (isinstance(value, str) and IN_USE_TEXT.match(value)):
            return False
    # The parser forgives what a marker never has: a key written twice (the first value
    # is dropped, and could be anything), spaces, escapes. Written back, it must be the
    # same bytes.
    return text in (compact := json.dumps(data, separators=(",", ":")), compact + "\n")


def _session_markers(folder: Path) -> bool:
    """Whether `folder` holds only what Claude Code writes there: a few markers, each
    named by a process id and holding that id. A link, a subfolder, a script, one file
    too many or a marker that says anything else makes it content, which the
    fingerprint must cover."""
    try:
        if folder.is_symlink():
            return False
        seen = 0
        with os.scandir(folder) as found:
            for entry in found:
                seen += 1
                if seen > IN_USE_MARKERS or not IN_USE_NAME.match(entry.name):
                    return False
                if not entry.is_file(follow_symlinks=False) or not _session_marker(Path(entry.path), entry.name):
                    return False
    except (OSError, ValueError, RecursionError):
        return False
    return True


def _tree_fingerprint(root: Path, deadline: float | None, installed_plugin: bool = False) -> tuple[str | None, str]:
    try:
        root = root.resolve()
    except (OSError, RuntimeError):
        return None, "path cannot be resolved"
    if not root.is_dir():
        return None, "not a folder"
    entries: list[tuple[str, Path]] = []
    total = 0
    # The folders the walk leaves out, by what they are and not by how they are
    # spelled: a link can reach one under another name (the short name NTFS gives
    # it, another case, another Unicode form), and then leads to content nobody
    # fingerprinted (security review of the commit, 2026-12-15).
    left_out: set[tuple[int, int]] = set()

    def leave_out(folder: Path) -> None:
        info = folder.lstat()
        left_out.add((info.st_dev, info.st_ino))

    # onerror: a subfolder that cannot be listed would otherwise be left out of the
    # fingerprint without a word, and approved content could hide in it.
    for current, dirs, files in os.walk(root, followlinks=False, onerror=_fail):
        # Sorted in place: the walk, and therefore the fingerprint, does not depend
        # on the order the filesystem lists entries in.
        kept = []
        for name in sorted(dirs):
            full = Path(current) / name
            # Skipped by name only when it is a real folder: a link called `.git` or
            # `__pycache__` is not git's store or what a run left behind, it is a way
            # out of the folder, and it went unseen (found on 2026-12-15 in three
            # commits a session had made on another machine and never pushed).
            if name in SKIPPED_DIRS and not full.is_symlink():
                leave_out(full)
                continue
            if installed_plugin and name == IN_USE_DIR and Path(current) == root and _session_markers(full):
                leave_out(full)
                continue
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
                # Inside the folder, but in what the fingerprint leaves out: `scripts ->
                # __pycache__`, `run.sh -> .git/x`. The link would be recorded and what it
                # leads to would not (security review of the commit, 2026-12-15).
                # Names are compared without their case: where the filesystem does not
                # tell `.GIT` from `.git`, a link to `.GIT/x` leads into git's store.
                inside = tuple(part.casefold() for part in real.relative_to(root).parts) if real != root else ()
                if any(part in SKIPPED_DIRS for part in inside) or (installed_plugin and inside[:1] == (IN_USE_DIR,)):
                    return None, f"a link leads to content that is not fingerprinted: {relative}"
                for place in (real, *real.parents):
                    if place == root or root not in place.parents:
                        break
                    try:
                        info = place.stat()
                    except OSError:
                        continue
                    if (info.st_dev, info.st_ino) in left_out:
                        return None, f"a link leads to content that is not fingerprinted: {relative}"
                # One hop only. What is recorded is where the link points, and a link
                # that reaches its target through another link (`a -> __pycache__/hop`,
                # `hop -> ../x.sh`) depends on that other one too, which may sit where
                # nothing is fingerprinted and be pointed elsewhere later.
                direct = Path(os.path.normpath(os.path.join(path.parent, os.readlink(path))))
                if direct != real:
                    return None, f"a link leads through another link: {relative}"
                digest.update(b"L" + os.readlink(path).encode("utf-8", "surrogateescape") + b"\0")
                continue
            # Only regular files are read. Opening a FIFO waits for a writer, and a hook
            # that hangs until its timeout lets the tool through; a device or a socket
            # is not content anyone reviewed. Checked before the open and again on the
            # open descriptor, so a file swapped in between does not slip through.
            if not stat.S_ISREG(path.lstat().st_mode):
                return None, f"not a regular file: {relative}"
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(descriptor, "rb") as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode):
                    return None, f"not a regular file: {relative}"
                total += info.st_size
                if total > MAX_BYTES:
                    return None, f"more than {MAX_BYTES // (1024 * 1024)} MiB"
                digest.update(b"X" if info.st_mode & 0o111 else b"F")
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


def install_request(tokens: list[str], cwd: str = "", cwd_known: bool = True, help_only: bool = False) -> Install | None:
    """The extension install in a command already split into tokens and stripped of
    `sudo`, `env` and the like; None if the command installs none. `cwd_known` is
    false after a `cd` whose target could not be read. `help_only`: the caller has
    seen that the line shows every word the installer gets, so `--help` without a
    source is the request for the usage text and not an install."""
    # A duplication of descriptors (`2>&1`, `>&2`, `2>&-`) is left among the tokens by
    # the shell splitter: it is not a word of the command, and read as one it became a
    # second operand or a destination (`git clone <URL> "$d" 2>&1`).
    tokens = [token for token in tokens if not FD_DUPLICATION.fullmatch(token)]
    if not tokens:
        return None
    program = os.path.basename(tokens[0])
    args = tokens[1:]

    if program in RUNNERS:
        if RUNNERS[program]:
            if not args or args[0] not in RUNNER_SUBCOMMANDS:
                return None
            args = args[1:]
        # Which word is the package is not read from the runner's options: the flags of
        # npm, pnpm, yarn and bun that take a value are many, and one missing from a
        # list moved the package (`npx --prefix /x skills add <URL>` ran `skills` and
        # was read as the package `/x`; security review of the push, 2026-12-01). Every
        # word is tried as the package instead, and the first that spells an install
        # answers. A `-c '…'` string is judged apart, as a shell string (`runner_calls`).
        for index, word in enumerate(args):
            if word.startswith("-"):
                continue
            rest = args[index + 1:]
            if OPAQUE.search(word):
                words = _positionals(rest, frozenset())
                if words and words[0] in SKILLS_INSTALL:
                    return Install("package", word, why="the package the runner would execute is built by the shell and cannot be read here, and it is asked to add, install or update something")
                continue
            found = _program_install(package_name(word), rest, cwd, cwd_known, help_only)
            if found is not None:
                return found
        return None
    return _program_install(program, args, cwd, cwd_known, help_only)


def _verb(words: list[str], verbs: tuple[str, ...] | frozenset[str]) -> int | None:
    """Where the first of `verbs` stands among `words`. Looked for, not expected first:
    an option that takes a value and is missing from the lists here would push it on
    (`claude --permission-mode auto plugin install …`)."""
    return next((index for index, word in enumerate(words) if word in verbs), None)


def _asks_help(args: list[str]) -> bool:
    """`--help` among the options, before any `--`."""
    for arg in args:
        if arg == "--":
            return False
        if arg == "--help":
            return True
    return False


def _one_source(what: str, operands: list[str], cwd: str, help_asked: bool = False) -> Install | None:
    if not operands and help_asked:
        # `npx skills add --help` installs nothing: with no source at all the installer
        # has only its usage to print (2026-12-05, denied while reading the options of
        # the installer the scan was about to use). With a source the line stays an
        # install: what an installer does with both is not for this hook to guess. And
        # the caller grants it only on a line that shows every word (`help_only`).
        return None
    if len(operands) > 1:
        # With an option of unknown arity in between (`add --x ./approved <URL>`) the
        # source may be any of them: an approved folder must not vouch for the rest.
        return Install(what, " ".join(operands), why="more than one operand: which one is the source cannot be told here. Install one source at a time, without options of the installer between")
    return _source(what, operands[0] if operands else "", cwd)


def _program_install(program: str, args: list[str], cwd: str, cwd_known: bool, help_only: bool = False) -> Install | None:
    if program in SKILLS_PACKAGES:
        words = _positionals(args, frozenset({"--skill", "-s", "--agent", "-a"}))
        if program in VERBLESS_INSTALLERS:
            # `npx add-skill <source>`: no verb, every word is a possible source.
            return _one_source("skill", words, cwd, help_only and _asks_help(args))
        at = _verb(words, SKILLS_INSTALL)
        if at is None:
            return None
        if words[at] in ("update", "upgrade"):
            return Install("skills update", " ".join(words[at + 1:]), why="an update replaces installed skills with whatever their sources serve now")
        # A word before the verb is there only through an option of unknown arity, and
        # may be what the installer takes as the source: an operand like the others
        # (commit security review, 2026-12-02).
        return _one_source("skill", words[:at] + words[at + 1:], cwd, help_only and _asks_help(args))

    if program in ("claude", "claude-code"):
        words = _positionals(args, CLAUDE_VALUE_FLAGS)
        at = _verb(words, ("plugin", "plugins"))
        if at is None:
            return None
        words = words[at + 1:]
        at = _verb(words, ("install", "i", "update", "marketplace"))
        if at is None:
            return None
        verb, words = words[at], words[at + 1:]
        if verb in ("install", "i"):
            if len(words) > 1:
                return Install(f"plugin {' '.join(words)}", " ".join(words), why="more than one operand: which one is the plugin cannot be told here. Install one plugin at a time")
            if not words and help_only and _asks_help(args):
                return None
            return _marketplace_plugin(words[0] if words else "")
        if verb == "update":
            return Install("plugin update", " ".join(words), why="an update replaces the plugin with whatever its marketplace serves now")
        at = _verb(words, ("add", "update"))
        if at is None:
            return None
        if words[at] == "update":
            return Install("marketplace update", " ".join(words[at + 1:]), why="an update replaces the marketplace with whatever its repository serves now")
        return _one_source("marketplace", words[at + 1:], cwd, help_only and _asks_help(args))

    if program == "git" and "clone" in args:
        return _clone(args, cwd, cwd_known)
    return None


GIT_CLONE_VALUE_FLAGS = frozenset({"-b", "--branch", "--depth", "-o", "--origin", "-c", "--config", "--reference", "--separate-git-dir", "-j", "--jobs", "--filter"})


def _clone(args: list[str], cwd: str, cwd_known: bool) -> Install | None:
    # `git -C <dir> clone`: the clone lands relative to <dir>, not to the cwd.
    before = args[:args.index("clone")]
    for index, arg in enumerate(before[:-1]):
        if arg == "-C":
            if OPAQUE.search(before[index + 1]):
                cwd_known = False
                continue
            moved = Path(os.path.expanduser(before[index + 1]))
            cwd = str(moved if moved.is_absolute() else Path(cwd or os.getcwd()) / moved)
    words = _positionals(args[args.index("clone") + 1:], GIT_CLONE_VALUE_FLAGS)
    if not words:
        return None
    # The destination is the second word, unless an option of clone that takes a value
    # and is missing from the list shifted it (`--template /t <URL> ~/.claude/skills/x`):
    # every word after the first is taken as a possible destination. Without one, the
    # clone lands in the cwd under the repository's name.
    named = words[1:]
    targets = [(word, Path(os.path.expanduser(word))) for word in named] or [
        (words[0], Path(Path(words[0].rstrip("/")).name.removesuffix(".git")))
    ]
    for word, target in targets:
        if named and OPAQUE.search(word):
            continue  # a destination built by the shell: not read here
        if not target.is_absolute():
            if not cwd_known:
                return Install("clone", words[0], why="it follows a cd to a folder built by the shell, so where it lands cannot be read here; give the clone an absolute destination")
            target = Path(cwd or os.getcwd()) / target
        if skills_folder(Path(os.path.normpath(target))):
            return Install("skill", words[0], why="a clone straight into a skills folder installs whatever the repository serves now")
    return None


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------

def installed(exclude: Path | None = None) -> list[tuple[str, str, Path]]:
    """[(kind, name, folder)] of the user-level skills, of the installed plugins and of
    what is synced from claude.ai (`<name>@synced`).

    Project skills (`<repo>/.claude/skills`) stay out: they arrive with the code and
    are reviewed with it. `exclude` is the plugin that is running this very check.
    """
    found: list[tuple[str, str, Path]] = []
    skills = claude_home() / "skills"
    for name, folder in _subfolders(skills) or []:
        if name.lower() != SYNCED:
            found.append(("skill", name, folder))
    found += _synced("skill", skills / SYNCED)
    plugins = _read(claude_home() / "plugins" / "installed_plugins.json").get("plugins")
    for name in sorted(plugins) if isinstance(plugins, dict) else []:
        for record in plugins[name] if isinstance(plugins[name], list) else []:
            path = record.get("installPath") if isinstance(record, dict) else None
            if isinstance(path, str) and _is_dir(Path(path)):
                found.append(("plugin", name, Path(path)))
    found += _synced("plugin", claude_home() / "plugins" / SYNCED)
    if exclude is not None:
        try:
            own = exclude.resolve()
        except (OSError, RuntimeError, ValueError):
            own = None
        found = [item for item in found if own is None or _resolved(item[2]) != own]
    return found


def _subfolders(folder: Path) -> list[tuple[str, Path]] | None:
    """The visible subfolders, by name. None if the folder cannot be listed."""
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return None
    return [(name, folder / name) for name in names if not name.startswith(".") and _is_dir(folder / name)]


def _synced(kind: str, root: Path) -> list[tuple[str, str, Path]]:
    """The skills or the plugins synced from claude.ai, one by one.

    Up to 0.13.3 `skills/synced` was taken for one skill: the files Claude Code rewrites
    beside the skills changed its fingerprint at every sync (13 values in 12 days on one
    machine), so it was reported again and again and no approval could hold. The plugins
    were not seen at all: they have no record in installed_plugins.json.

    A folder that cannot be listed is returned as it is: it gets no fingerprint, and is
    reported. The copy of an older version, kept while a session uses it, counts too.
    """
    if not _is_dir(root):
        return []
    accounts = _subfolders(root)
    if accounts is None:
        return [(kind, SYNCED, root)]
    found = []
    for _, account in accounts:
        folders = _subfolders(account)
        if folders is None:
            found.append((kind, SYNCED, account))
            continue
        for name, folder in folders:
            found.append((kind, f"{_synced_name(kind, name, folder)}@{SYNCED}", folder))
    return found


def _synced_name(kind: str, name: str, folder: Path) -> str:
    """A plugin's folder may be called by an id: the name is in its manifest. It ends up
    in the agent's context, so only a plain word is taken from there."""
    if kind == "plugin":
        declared = _read(folder / ".claude-plugin" / "plugin.json").get("name")
        if isinstance(declared, str) and PLUGIN_NAME.match(declared):
            return declared
    return name


def _is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except (OSError, ValueError):  # a NUL in a recorded path raises ValueError
        return False


def _resolved(path: Path) -> Path | None:
    try:
        return path.resolve()
    except (OSError, RuntimeError, ValueError):
        return None


def unapproved(exclude: Path | None = None, seconds: float = 4.0) -> list[tuple[str, str, str]]:
    """[(kind, name, fingerprint or "")] of the installed extensions whose content is
    not approved. "" means no fingerprint: too large, unreadable, not a regular file,
    or not reached in `seconds`. Those are listed, never dropped: a slow or broken
    extension must not hide the ones after it (security review of the push, 2026-12-01)."""
    allowed = approved_fingerprints()
    deadline = time.monotonic() + seconds
    missing = []
    for kind, name, folder in installed(exclude):
        fingerprint, _ = tree_fingerprint(folder, deadline, installed_plugin=kind == "plugin")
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
            fingerprint, why = tree_fingerprint(folder, installed_plugin=kind == "plugin")
            status = "approved" if fingerprint in allowed else "not approved" if fingerprint else f"no fingerprint ({why})"
            print(f"{status}\t{kind}\t{name}\t{fingerprint or '-'}\t{folder}")
        return 0
    print(__doc__.strip().splitlines()[-2].strip(), file=sys.stderr)
    print(__doc__.strip().splitlines()[-1].strip(), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
