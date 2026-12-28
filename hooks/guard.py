#!/usr/bin/env python3
"""Guardrail — PreToolUse hook for Claude Code.

Reads from stdin the JSON that Claude Code passes to hooks:
    {"tool_name": "...", "tool_input": {...}, "cwd": "...", "session_id": "..."}
and answers on stdout with a decision:
    allow  -> no output (the tool proceeds)
    ask    -> asks for confirmation. In an interactive session the person gets the
              prompt, in auto mode too; where nobody can answer (`claude -p`) the
              call is refused (docs/cases/2026-12-19-claude-code-changes.md)
    deny   -> blocks the tool and explains the reason to Claude. Nobody can approve
              it from a prompt: for what must not depend on a quick yes

Four families of rules, all in the `decide` function:
    Bash        destructive commands, deploys that delete, SQL from the CLI on prod,
                reads of secrets from the shell (cat .env), shell writes to the
                guardrail configuration, invoked scripts (read and scanned); the same
                for the commands of Monitor
    mcp__*__*   SQL queries via MCP servers: writes on prod, DELETE/UPDATE without WHERE;
                every other MCP server: destructive or mutating operations
    Write/Edit  secret files, home dotfiles, ~/.claude, the guardrail configuration
                itself, and everything outside the project
    Read        secret files, ~/.ssh and the other credential directories

With ~/.config/guardrail/mask.tsv present, it also maps the placeholders in the
tool input back to the real terms, runs every shell command through the masking
runner and denies the tools whose result cannot be masked (see hooks/mask.py).
Without the map, no difference.

Guardrail applies only in the projects that opted in: those with a `.guardrail.json`
in the root or in a parent directory (see `is_active`). Elsewhere only the rules
that protect guardrail itself apply (its configuration, its code, the Claude Code
settings), plus masking, which follows the map and not the project.
The lists in `.guardrail.json` add up to those in `~/.guardrail.json`, which however
turns nothing on by itself. See README.md.

Standard library only. No dependencies, no network.
"""
from __future__ import annotations

import fnmatch
import functools
import hashlib
import json
import os
import re
import shlex
import signal
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

import approvals  # hooks/approvals.py: the confirmations already given in this session
import extensions  # hooks/extensions.py: installs of skills and plugins, approved fingerprints
import git_loss  # hooks/git_loss.py: what a `reset --hard` or a `branch -D` would lose, asked to git
import mask  # hooks/mask.py: masking of reserved terms, active only with the map

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DEFAULT_CONFIG = {
    # Regexes (case-insensitive) that, when they appear in the command or in the
    # MCP server name, mark the target as PRODUCTION.
    "prod_patterns": [r"\bprod(uction|uzione)?\b", r"\blive\b"],
    # Exact names of MCP servers that are production (often just "postgres").
    "prod_mcp_servers": [],
    # Shared but non-prod MCP servers: writes ask for confirmation.
    "ask_mcp_servers": [],
    # MCP servers that write text (documents, notes): the text of their content
    # fields does not count for recognizing a production target. Exact name only,
    # declared by whoever configures the project.
    "prose_mcp_servers": [],
    # Extra regexes on the Bash command: hard block / confirmation / exception.
    "deny_commands": [],
    "ask_commands": [],
    "allow_commands": [],
    # Scripts already read and approved: {"path": regex, "sha256": fingerprint}. They
    # exempt only the content scan, and only as long as the content does not change.
    "allow_scripts": [],
}
# `"remember_approvals": false` in any of the files: every confirmation is asked again.
REMEMBER = "remember_approvals"

# The entries of these keys are objects, not regexes: they must not be converted to strings.
OBJECT_KEYS = frozenset({"allow_scripts"})

WRITE_SQL = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|TRUNCATE|ALTER|CREATE|GRANT|REVOKE|REPLACE|MERGE|RENAME|VACUUM\s+FULL)\b",
    re.I,
)
READ_ONLY_START = re.compile(r"^\s*(SELECT|WITH|EXPLAIN|SHOW|DESCRIBE|DESC|TABLE|VALUES|\\d)", re.I)

# Words that say "there is SQL here". They keep the `query` field of an MCP
# server that does not speak SQL at all from being treated as a query.
SQL_KEYWORD = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|WITH|CREATE|DROP|ALTER|TRUNCATE|GRANT|REVOKE|MERGE|REPLACE"
    r"|CALL|DO|COPY|EXPLAIN|SHOW|DESCRIBE|VACUUM|ANALYZE|REFRESH|BEGIN|COMMIT|ROLLBACK)\b",
    re.I,
)
# Statements that neither read nor write: they delimit a transaction or touch
# the session state. They do not turn a read into a write.
SQL_NEUTRAL = re.compile(r"^\s*(BEGIN|START\s+TRANSACTION|COMMIT|ROLLBACK|END|SET|SHOW)\b", re.I)
# `SELECT ... INTO table` creates a table: it reads like a read, it writes.
SELECT_INTO = re.compile(r"^\s*SELECT\b(?![^;]*\bINSERT\b)[^;]*\bINTO\s+[\w\".]+", re.I | re.S)
# Functions that inside a SELECT are not reads: they run SQL elsewhere, touch
# the filesystem, terminate sessions, advance sequences. `SELECT` alone proves
# nothing, and the SQL these run sits inside a literal, which is exactly where
# the skeleton does not look.
SQL_UNSAFE_FUNC = re.compile(
    r"\b(dblink(_exec)?|query_to_xml|pg_terminate_backend|pg_cancel_backend|pg_read_(binary_)?file"
    r"|pg_ls_dir|lo_(import|export|unlink)|pg_stat_statements_reset|pg_logical_slot_get_changes"
    r"|setval|nextval|load_file|sys_exec|sys_eval)\s*\(",
    re.I,
)
# MySQL: `SELECT … INTO OUTFILE` writes a file on the server.
SELECT_OUTFILE = re.compile(r"\bINTO\s+(OUTFILE|DUMPFILE)\b", re.I)
# Opening of a dollar-quote: $$ or $tag$.
DOLLAR_TAG = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$")


def normalized_sql(sql: str) -> tuple[str, bool]:
    """The SQL with literals and comments emptied, and whether the result can be trusted.

    Walks the text once keeping state — text, quoted literal (with doubled
    `''`), dollar-quote with tag, line comment, nestable block comment —
    because literals and comments interleave and no order of substitutions
    holds up: a quote inside `/* … */` is not a quote for the database, but it
    is for a regex, and a `DELETE` can hide in there.

    Applies only to pure SQL (payload of an MCP tool), NEVER to a shell line:
    there the quotes delimit the payload of `psql -c '...'` and emptying them
    would hide the real write.

    The second value is false when at the end of the text a literal or a comment
    is still open: the text is not understood, and whoever does not understand
    does not authorize.
    """
    pieces: list[str] = []
    reliable = True
    i, n = 0, len(sql)
    while i < n:
        if sql.startswith("--", i):
            end = sql.find("\n", i)
            pieces.append(" ")
            i = n if end == -1 else end
            continue
        if sql.startswith("/*", i):
            level, j = 1, i + 2
            while j < n and level:
                if sql.startswith("/*", j):
                    level, j = level + 1, j + 2
                elif sql.startswith("*/", j):
                    level, j = level - 1, j + 2
                else:
                    j += 1
            reliable = reliable and level == 0
            pieces.append(" ")
            i = j
            continue
        if sql[i] == "'":
            j, closed = i + 1, False
            while j < n:
                if sql[j] != "'":
                    j += 1
                elif j + 1 < n and sql[j + 1] == "'":
                    j += 2
                else:
                    closed, j = True, j + 1
                    break
            reliable = reliable and closed
            pieces.append(" '' ")
            i = j
            continue
        if (opening := DOLLAR_TAG.match(sql, i)):
            tag = opening.group(0)
            closing = sql.find(tag, opening.end())
            reliable = reliable and closing != -1
            pieces.append(" '' ")
            i = n if closing == -1 else closing + len(tag)
            continue
        pieces.append(sql[i])
        i += 1
    return "".join(pieces), reliable


def classify_sql(sql: str) -> str:
    """`read`, `write` or `uncertain`.

    `uncertain` is not a fallback: it is the honest answer for a `DO $$ … $$`, a
    `CALL`, a `COPY … FROM`, an unclosed literal. Whoever receives it must not
    guess — on production it stops and shows the query.
    """
    skeleton, reliable = normalized_sql(sql)
    if not reliable:
        return "uncertain"
    statements = [s for s in skeleton.split(";") if s.strip()]
    if not statements:
        return "uncertain"
    if any(WRITE_SQL.search(s) or SELECT_INTO.match(s) or SELECT_OUTFILE.search(s) for s in statements):
        return "write"
    if any(SQL_UNSAFE_FUNC.search(s) for s in statements):
        return "uncertain"
    if all(READ_ONLY_START.match(s) or SQL_NEUTRAL.match(s) for s in statements):
        return "read"
    return "uncertain"


def exposed_query(sql: str, limit: int = 300) -> str:
    """The query inside the message: whoever decides must see what would run.

    Credentials are redacted — a connection string in a payload would end up in
    the transcript and in the log — and the text is truncated, because it serves
    to decide, not to archive. Values stay visible: they are what makes the query
    judgeable. They may however be personal data, and the message says so.
    """
    clean = re.sub(r"(?i)\b(password|pwd|passwd|token|secret|api[_-]?key)\s*=\s*('[^']*'|[^\s')]+)", r"\1=***", sql)
    clean = re.sub(r"(?i)(://[^:\s/@]+):[^@\s/]+@", r"\1:***@", clean)
    clean = " ".join(clean.split())
    if len(clean) > limit:
        clean = f"{clean[:limit]}… (+{len(clean) - limit} characters)"
    return clean

# Maximum size of an invoked script that the hook scans with every rule. Above it, and
# up to the second limit, it only looks for the project's deny_commands.
SCRIPT_MAX_BYTES = 256 * 1024
SCRIPT_SEARCH_MAX_BYTES = 2 * 1024 * 1024
# Claude Code gives the hook 10 s (hooks/hooks.json), then cancels it and the call goes
# on: a script still being read at that point passes unseen. Seconds from the start by
# which the scan of the scripts, and then the search for deny_commands, must be over.
SCAN_SECONDS = 7.0
MAX_SCRIPTS = 100  # read for one command, with those that a script launches
SEARCH_SECONDS = 8.5
STARTED = time.monotonic()


def _read_json(path: Path) -> dict:
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def project_config(start: str) -> Path | None:
    """The .guardrail.json that applies to `start`: the first one walking up to the root.

    The one in the home does not count: those are the user's shared lists, and if it
    counted as project configuration it would turn guardrail on in every folder under
    the home.
    """
    if not start:
        return None
    try:
        current = Path(start).resolve()
        home = Path.home().resolve()
    except (OSError, RuntimeError):
        return None
    # Any entry with that name counts, not only a file: a link to /dev/null or a
    # directory in its place must not turn guardrail off.
    for candidate in [current, *current.parents]:
        probe = candidate / ".guardrail.json"
        if candidate != home and os.path.lexists(probe):
            return probe
    return None


def is_active(cwd: str) -> bool:
    """Is guardrail on here? Only where a .guardrail.json says so.

    It is enough that the working directory or the project the session started
    from (CLAUDE_PROJECT_DIR) has one: a `cd` outside the project does not turn it off.
    """
    if os.environ.get("GUARDRAIL_CONFIG"):
        return True
    return any(project_config(start) for start in (cwd or os.getcwd(), os.environ.get("CLAUDE_PROJECT_DIR", "")))


def load_config(cwd: str) -> dict:
    """Merges defaults, ~/.guardrail.json and the project's .guardrail.json."""
    config = {key: list(value) for key, value in DEFAULT_CONFIG.items()}
    config[REMEMBER] = True

    sources: list[Path] = []
    override = os.environ.get("GUARDRAIL_CONFIG")
    if override:
        sources.append(Path(override))
    else:
        sources.append(Path.home() / ".guardrail.json")
        project = project_config(cwd or os.getcwd()) or project_config(os.environ.get("CLAUDE_PROJECT_DIR", ""))
        if project:
            sources.append(project)

    for source in sources:
        for key, value in _read_json(source).items():
            if key == REMEMBER:
                config[REMEMBER] = config[REMEMBER] and value is not False
            elif key in config and isinstance(value, list):
                config[key].extend(value if key in OBJECT_KEYS else (str(item) for item in value))
    return config


def project_root(cwd: str) -> Path | None:
    """The project's git root (or the cwd itself if it is not a repo)."""
    if not cwd:
        return None
    try:
        current = Path(cwd).resolve()
    except OSError:
        return None
    for candidate in [current, *current.parents]:
        if (candidate / ".git").exists():
            return candidate
    return current


def git_root(path: Path) -> Path | None:
    """The working tree `path` is in — it may not exist yet — or None."""
    for candidate in [path, *path.parents]:
        if os.path.lexists(candidate / ".git"):
            return candidate
    return None


def repository_of(root: Path) -> Path | None:
    """The repository the working tree `root` belongs to: the git directory all its
    worktrees share. For the main one it is `<root>/.git`; for a linked one
    (`git worktree add`) the `.git` *file* names its own directory under
    `<repository>/worktrees/`, which names the shared one in `commondir`.

    Both sides must agree: the repository lists the worktree in
    `worktrees/<name>/gitdir`. A `.git` file somebody drops in a folder to point at
    the project does not make that folder part of it. A submodule has a `.git`
    file too, but no `commondir`: it is another repository.
    """
    marker = root / ".git"
    try:
        if marker.is_dir():
            return marker.resolve()
        first = marker.read_text(encoding="utf-8", errors="replace").splitlines()[0]
        if not first.startswith("gitdir:"):
            return None
        own = Path(first[len("gitdir:"):].strip())
        own = own if own.is_absolute() else root / own
        common = (own / "commondir").read_text(encoding="utf-8").strip()
        listed = Path((own / "gitdir").read_text(encoding="utf-8").strip())
        listed = listed if listed.is_absolute() else own / listed
        if listed.resolve() != marker.resolve():
            return None
        return (own / common).resolve()
    except (OSError, RuntimeError, IndexError, UnicodeDecodeError):
        return None


def same_repository(path: Path, root: Path | None) -> bool:
    """Is `path` in a working tree of the same repository as the project `root`?

    A project that works by `git worktree add ../x` has its branches checked out
    next to it (`~/repos/atlas-fix`, `~/atlas-wt/review`): they are the project in
    another folder, not "another repo" of rule 5. Replaying three weeks of
    sessions of one machine on 2026-12-01, about 1,000 of 1,136 "write outside
    the project" confirmations were edits in such a worktree.
    """
    if root is None or ".git" in path.parts:
        return False  # hooks and config of the repository are not a worktree's files
    other = git_root(path)
    if other is None:
        return False
    try:
        home, real_other, real_root = Path.home().resolve(), other.resolve(), root.resolve()
    except (OSError, RuntimeError):
        return False
    # A worktree is a folder of its own: never the home or what contains it, never
    # what contains the project. A `.git` file and two files in `.git/worktrees/`
    # are enough to declare one (review of 2026-12-01): declared around the home,
    # it would make the whole home the project.
    if is_inside(home, real_other) or is_inside(real_root, real_other):
        return False
    here = repository_of(root)
    return here is not None and here == repository_of(other)


# ---------------------------------------------------------------------------
# Decisions
# ---------------------------------------------------------------------------

class Decision(Exception):
    """`key`: for a confirmation that may be remembered, what a yes to it covers, in words
    (see hooks/approvals.py). Empty: it is asked every time."""

    def __init__(self, verdict: str, reason: str, key: str = ""):
        super().__init__(reason)
        self.verdict = verdict
        self.reason = reason
        self.key = key


class Remembered:
    """What the person has already said yes to in this session, for the call being judged."""

    given: frozenset[str] = frozenset()  # digests, from approvals.given
    used = False  # a question was not asked because of it

    @classmethod
    def holds(cls, key: str) -> bool:
        found = bool(key) and approvals.digest(key) in cls.given
        cls.used = cls.used or found
        return found


class Verdicts:
    """Several checks on one command. A block is raised at once; the first confirmation
    waits for the others, one of which may block: until 2026-12-22 `rm "$F"; git push
    --force` asked about the rm, and the yes to that question let the push through."""

    def __init__(self) -> None:
        self.question: Decision | None = None

    def run(self, check: Callable, *args) -> None:
        try:
            check(*args)
        except Decision as found:
            if found.verdict == "deny":
                raise
            self.question = self.question or found

    def ask(self, reason: str) -> None:
        self.question = self.question or Decision("ask", reason)

    def settle(self) -> None:
        if self.question is not None:
            raise self.question


class Sudo:
    """`shows`: every `sudo` of the command being judged only shows something (see
    sudo_only_shows). Not for the scripts it launches: what they do is not on the line."""

    shows = False


class GitLoss:
    """What the `git reset --hard`, or the `git branch -D`, of the command being judged would
    lose, as git says (git_losses): "" for nothing. The kind that is not here was not looked
    at, and asks. It is about the line itself: not about the strings it passes to a shell,
    nor the scripts and the code it launches."""

    found: dict[str, str] = {}
    spared = False  # a question was not asked because of it


def deny(reason: str) -> None:
    raise Decision("deny", reason)


def ask(reason: str, key: str = "") -> None:
    if not Remembered.holds(key):
        raise Decision("ask", reason, key)


def matches_any(patterns: list[str], text: str) -> str | None:
    for pattern in patterns:
        try:
            if re.search(pattern, text, re.I):
                return pattern
        except re.error:
            continue
    return None


# ---------------------------------------------------------------------------
# Bash: deletions
# ---------------------------------------------------------------------------

# `timeout [options] 60 cmd`: launches cmd, which stays in command position.
TIMEOUT_PREFIX = r"\btimeout\s+(?:[^\s;&|]+\s+)*?\d[\d.]*[smhd]?\s+"
# In command position, also behind whatever launches the following command without
# changing it: `command rm -rf "$X"` (the nvm.sh form), `env rm`, `FOO=1 rm`.
RM_PREFIX = r"(?:(?:command|builtin|exec|nohup|time|env(?:\s+-[^\s;&|]+)*|\w+=[^\s;&|]*)\s+)*"
# Also after `do`, `then`, `else` and `{`: `for d in …; do rm -rf $d; done` was
# invisible until 2026-11-08, the rm never being at the start of a segment.
RM_ANY = re.compile(
    r"(?:(?:^|[;&|({\n])\s*(?:(?:do|then|else)\s+)?" + RM_PREFIX + r"|\bsudo\s+|\bxargs\s+(?:-[a-zA-Z0-9]+\s+)*|" + TIMEOUT_PREFIX
    + r")rm\s+(?P<args>[^;&|)\n]*)",
    re.M,
)
RM_RECURSIVE_FLAG = re.compile(r"(?:^|\s)(?:-[a-zA-Z]*r[a-zA-Z]*|--recursive)(?:\s|$)")
DANGEROUS_RM_TARGET = re.compile(
    r"""^(?:["']?)(?:
        \$|\{\$|              # variable: $HOME, $S, ${X}
        ~|                    # home
        /home/[^/\s"']+/?["']?$ |  # /home/user
        /root/?["']?$ |
        /(?:[a-z]+/?)?["']?$ |     # /, /usr, /etc ...
        \.\.?["']?$ |         # . or ..
        \.\*|\.\[|\.\.\?\*|   # hidden globs: .* .[!.]* ..?*
        \*["']?$              # * alone
    )""",
    re.X,
)
FIND_DELETE = re.compile(
    r"(?:^|[;&|({]\s*)(?:(?:do|then|else)\s+)?(?:sudo\s+|" + TIMEOUT_PREFIX + r")?find\s+(?P<root>[^-\s;&|][^\s;&|]*)?[^;&|]*?(?:-delete\b|-exec\s+(?:sudo\s+)?rm\b)"
)


# A temporary path with a literal suffix: `$TMPDIR/build`, `${TMPDIR:-/tmp}/x`,
# `/tmp/claude-1000/scratch/y`. The first component after the temp root must be
# a literal name, not a glob, `.`, `..` or another variable. The harness itself
# sets TMPDIR and tells the agent to use it: between 2026-10-01 and 2026-11-07,
# 150 of the 174 rm decisions in real use were cleanups of such a path, each of
# them retried by the agent with the literal path — same effect, one wasted turn.
TEMP_ROOT = r"(?:\$\{TMPDIR(?::-/(?:var/)?tmp)?\}|\$TMPDIR|/tmp|/var/tmp)"
TEMP_TARGET = re.compile(TEMP_ROOT + r"/(?P<first>[\w][\w.@+=,-]*\*?)(?:/|$)")
# Only an assignment that stands alone, followed by a separator: `S=$TMPDIR/x rm -rf $S`
# sets S for rm's environment, while `$S` was expanded before, with the old value
# (review of 2026-12-01). No backslash in the value: `\.\.` is `..` to the shell.
ALONE = r"(?=[ \t]*(?:[;&|)\n]|$))"
TEMP_ASSIGNMENT = re.compile(
    r"(?:^|[;&|(\n]\s*)(?P<name>[A-Za-z_]\w*)=(?P<value>(?P<q>[\"']?)" + TEMP_ROOT + r"/[^\s;&|()\"'\\]*(?P=q))" + ALONE
)
# Everything that gives a variable a value: `X=`, `X+=`, `for X in`, `read X`,
# `printf -v X`, `declare/typeset/local/export/readonly/mapfile/readarray X`,
# `getopts … X`, `unset X`.
ANY_ASSIGNMENT = re.compile(
    r"(?:^|[;&|({\n]\s*|\s)(?P<name>[A-Za-z_]\w*)(?:\[[^\]]*\])?\+?="  # `T[0]=` sets T too
    r"|\b(?:for|select)\s+(?P<loop>[A-Za-z_]\w*)\s+in\b"
    r"|\$\{(?P<param>[A-Za-z_]\w*):?=" # ${X:=default} assigns too
    r"|\bgetopts\s+\S+\s+(?P<opt>[A-Za-z_]\w*)\b"
)
# Builtins that take a list of names: every word up to the separator counts
# (`read -r A B`, `declare -x A=1 B=2`), options skipped; `printf` names a
# variable only with `-v` (`printf -v NAME`, `printf -vNAME`): it enters when
# its first word looks like an option, quotes allowed (`-'v'NAME`), and
# builtin_names decides on the unquoted token.
# A builtin is a word of its own: in `python3 w.py $W/local 4 2000` the `local` is
# the tail of a path, and reading `4` as its variable made the whole command
# opaque (2026-12-01: every scratchpad cleanup next to a folder called `local`,
# `export` or `read` was denied). After `/`, `.`, `-`, `$`, `=` or a letter it is
# part of another word.
NAMING_BUILTIN = re.compile(
    r"(?<![\w/.$=-])(?P<builtin>read|unset|declare|typeset|local|export|readonly|mapfile|readarray|printf(?=\s+[\"'\\]*-))\s+(?P<words>[^;&|\n()]*)"
)
# Options that consume the next word (`read -p "Name: " X`, `mapfile -d '' X`):
# that word is not a name.
OPTION_WITH_ARGUMENT = {
    "read": frozenset("dinNptu"),
    "mapfile": frozenset("cCdnOsu"),
    "readarray": frozenset("cCdnOsu"),
}
PLAIN_OPTION = re.compile(r"-[A-Za-z]{1,3}")
PLAIN_NAME = re.compile(r"[A-Za-z_]\w*")
PRINTF_V = re.compile(r"-v(?P<name>[A-Za-z_]\w*)?")
# A redirection among the words (`read X <<< "$line"`, `read X < file`): the
# operator alone consumes the next word; attached (`<file`) it is complete.
REDIRECTION = re.compile(r"\d*(?:<<<|<>|>>|<|>)(?P<rest>.*)")
# `eval` and `source` give variables values the text does not show: with them in
# the command nothing is exempt.
OPAQUE_SHELL = re.compile(r"(?:^|[;&|({\s])(?:eval|source|\.)\s")
# Whatever lets later text run before earlier text, or text that is not on the
# line: loops (`for ((…))` too), functions (`f ( )`), brace bodies, traps, and the
# commands that run others (xargs, find -exec; a find that only lists does not). Broad on purpose: a false match
# only falls back to "a source anywhere taints everything". With one of them in the command the order of the
# words says nothing about the order of execution.
BACKWARD_FLOW = re.compile(
    r"(?:^|[;&|({\s])(?:for|while|until|select|function|trap|coproc|do|done|xargs|watch|parallel)(?:\s|$|\(\()"
    r"|\bfor\s*\(\(|\(\s*\)|(?<!\$)\{|\bfind\b[^;&|\n]*\s-(?:exec|execdir|ok|okdir)\b"
)
# `F=$S/final`: a variable built on another one, with a literal suffix or none.
# An opening quote must close right after the value: in `F="$S/a b"` the value
# goes on past the space, and what is read here would not be what rm receives.
DERIVED_ASSIGNMENT = re.compile(
    r"(?:^|[;&|(\n]\s*)(?P<name>[A-Za-z_]\w*)=(?P<quote>[\"']?)\$\{?(?P<base>[A-Za-z_]\w*)\}?"
    r"(?P<rest>/[^\s;&|()\"'\\]*)?(?P=quote)" + ALONE
)
# `T=$(mktemp -d)`: a folder (or a file) the command has just created for itself.
# Arguments without expansions only: `mktemp -d "$X/…"` is somewhere else.
MKTEMP_ASSIGNMENT = re.compile(
    r"(?:^|[;&|(\n]\s*)(?P<name>[A-Za-z_]\w*)=(?P<quote>\"?)\$\(\s*mktemp(?:\s+[^\s;&|()$`<>\"'\\]+)*\s*\)(?P=quote)" + ALONE
)
# `for n in 1 2; do`: a loop over words written on the line. Plain words only:
# no path, no `..`, no expansion, no glob. The blank between words is required:
# with `[ \t]*` a long word could be split in every possible way (the replay of
# 2026-12-01 hung on a `for f in` over forty controller names).
LITERAL_LOOP = re.compile(
    r"(?:^|[;&|({\n]\s*)for\s+(?P<name>[A-Za-z_]\w*)\s+in\s+"
    r"(?P<words>\w[\w.@+=,-]*(?:[ \t]+\w[\w.@+=,-]*)*)[ \t]*(?:;|\n)\s*do\b"
)


OPAQUE_SENTINEL = "*"


def assigned_names(cmd: str) -> dict[str, int]:
    """How many times each variable is given a value. The key `*` (OPAQUE_SENTINEL)
    appears when a naming builtin names its variable in a way the text does not
    show — `read $N`, `declare -n ref=X` (a nameref writes through), `read {A,B}`
    — and then nothing about the command's variables can be trusted."""
    counts: dict[str, int] = {}

    def seen(name: str) -> None:
        counts[name] = counts.get(name, 0) + 1

    for m in ANY_ASSIGNMENT.finditer(cmd):
        seen(m.group("name") or m.group("loop") or m.group("param") or m.group("opt"))
    for m in NAMING_BUILTIN.finditer(cmd):
        builtin_names(m.group("builtin"), m.group("words"), seen)
    return counts


def builtin_names(builtin: str, words: str, seen) -> None:
    """Calls `seen` with every variable the builtin's argument list names. The
    words are split as the shell would (`T"MPDIR"`, `TMP\\DIR`, `-'n'` are
    `TMPDIR`, `TMPDIR`, `-n` once the builtin sees them); whatever is not then a
    plain name or a plain option — `$N`, `{A,B}`, `A?`, an unbalanced quote, a
    nameref option — is reported as OPAQUE_SENTINEL. A substitution in a value
    (`export V=$(…)`) runs in a subshell and cannot touch the caller's variables:
    check_bash has already turned backticks into `$(…)`, and the parenthesis ends
    the words."""
    try:
        tokens = shlex.split(words)
    except ValueError:
        seen(OPAQUE_SENTINEL)
        return
    takes_argument = OPTION_WITH_ARGUMENT.get(builtin, frozenset())
    skip_next = want_name = False
    for token in tokens:
        if skip_next:
            skip_next = False
            continue
        if token == "--":
            continue
        redirection = REDIRECTION.fullmatch(token)
        if redirection:
            skip_next = not redirection.group("rest")
            continue
        if token.startswith("-"):
            if builtin == "printf":
                attached = PRINTF_V.fullmatch(token)
                if attached is None:
                    seen(OPAQUE_SENTINEL)
                elif attached.group("name"):
                    seen(attached.group("name"))
                    return
                else:
                    want_name = True
                continue
            if "n" in token or not PLAIN_OPTION.fullmatch(token):
                seen(OPAQUE_SENTINEL)  # `declare -n` writes through; `-p"x"`, `-vNAME`: unknown shape
                continue
            with_argument = [i for i, letter in enumerate(token[1:]) if letter in takes_argument]
            if with_argument == [len(token) - 2]:
                skip_next = True  # `read -rd X`: the argument is the next word
            elif with_argument:
                seen(OPAQUE_SENTINEL)  # `read -dr X`: the rest of the cluster is the argument
            continue
        if builtin == "printf" and not want_name:
            return  # the format string: printf without -v names nothing
        name = token.partition("=")[0].removesuffix("+")
        if PLAIN_NAME.fullmatch(name):
            seen(name)
        else:
            seen(OPAQUE_SENTINEL)
        if builtin == "printf":
            return


class TempNames:
    """What a command says, on its own line, about the temporary paths it deletes.

    `aliases`: the variables it sets, once, to a temporary path with a literal
    suffix — directly (`S=$TMPDIR/snap`) or through another such variable
    (`F=$S/final`). Each one with where the chain starts and whether it hangs
    from `$TMPDIR` or from a literal root (`/tmp/claude-1000/…`).
    `made`: the variables it sets, once, to `$(mktemp …)`.
    `loops`: the `for` variables that range over plain words written on the line
    (`for n in 1 2`), with one of those words.
    A variable assigned twice, or to anything else, stays opaque.

    `eval` and `source` give variables values the text does not show. Until
    2026-12-01 one of them anywhere made everything opaque, and a project whose
    commands start or end with `source env.sh` had every scratchpad cleanup
    denied (53 in three weeks of one project). They now count by position, where
    position means order of execution — a command without loops, functions or
    traps: what comes *after* the rm cannot change what it deletes, and a variable
    set to a literal path *after* the source holds that path. `$TMPDIR` itself is
    never set on the line, so a source anywhere before the rm still taints it.
    """

    def __init__(self, cmd: str, inherited: bool = False) -> None:
        """`inherited`: the line around `cmd` set TMPDIR or ran a source/eval (see
        check_inline_shell): `$TMPDIR` here is not the harness's either."""
        counts = assigned_names(cmd)
        self.hard = inherited or "TMPDIR" in counts or OPAQUE_SENTINEL in counts
        self.opaque = [m.start() for m in OPAQUE_SHELL.finditer(cmd)]
        self.unordered = bool(self.opaque) and BACKWARD_FLOW.search(cmd) is not None
        self.aliases: dict[str, tuple[str, int, int, bool]] = {}
        self.made: dict[str, int] = {}
        self.loops: dict[str, str] = {}
        if self.hard:
            return
        found = [(m.start(), "direct", m) for m in TEMP_ASSIGNMENT.finditer(cmd)]
        found += [(m.start(), "derived", m) for m in DERIVED_ASSIGNMENT.finditer(cmd)]
        for start, kind, m in sorted(found, key=lambda item: item[0]):
            name = m.group("name")
            if counts.get(name) != 1 or name in self.aliases:
                continue
            if kind == "direct":
                value = m.group("value").strip("\"'")
                if TEMP_TARGET.match(value):
                    self.aliases[name] = (value, start, start, value.startswith("$"))
            elif m.group("base") in self.aliases:
                value, origin, _, from_tmpdir = self.aliases[m.group("base")]
                self.aliases[name] = (value + (m.group("rest") or ""), origin, start, from_tmpdir)
        for m in MKTEMP_ASSIGNMENT.finditer(cmd):
            if counts.get(m.group("name")) == 1:
                self.made[m.group("name")] = m.start()
        for m in LITERAL_LOOP.finditer(cmd):
            name = m.group("name")
            if counts.get(name) == 1 and name not in self.aliases and name not in self.made:
                self.loops[name] = m.group("words").split()[0]

    def _tainted(self, since: int, at: int) -> bool:
        """Did an eval or a source run between `since` and `at`?"""
        if not self.opaque:
            return False
        return self.unordered or any(since < p < at for p in self.opaque)

    def tmpdir_ok(self, at: int) -> bool:
        """Is `$TMPDIR` still the harness's at position `at`?"""
        return not self.hard and not self._tainted(-1, at)

    def aliases_at(self, at: int) -> dict[str, str]:
        """The aliases already set at position `at`, and whose value can be trusted there."""
        return {
            name: value
            for name, (value, origin, defined, from_tmpdir) in self.aliases.items()
            if defined < at and not self._tainted(-1 if from_tmpdir else origin, at)
        }

    def made_at(self, at: int) -> set[str]:
        return {name for name, origin in self.made.items() if origin < at and not self._tainted(origin, at)}


def temp_target(arg: str, aliases: dict[str, str], tmpdir_ok: bool = True, loops: dict[str, str] | None = None) -> str | None:
    """The temporary path `arg` names, or None if it is not one. Resolves a leading
    `$VAR`/`${VAR}` through `aliases`, and a literal loop variable (`$S/tree$n` under
    `for n in 1 2`) through one of its words: none of them can leave the folder.
    Refuses a `..` component (`$TMPDIR/x/../../etc` leaves the folder) and the names
    that, with TMPDIR empty, would land on a real top-level directory
    (`$TMPDIR/snap` → `/snap`)."""
    bare = arg.replace("\"", "").replace("'", "")
    m = re.match(r"\$\{?([A-Za-z_]\w*)\}?(?P<rest>/.*)?$", bare)
    if m and m.group(1) in aliases:
        bare = aliases[m.group(1)] + (m.group("rest") or "")
    for name, word in (loops or {}).items():
        bare = re.sub(r"\$\{" + name + r"\}|\$" + name + r"(?!\w)", word, bare)
    found = TEMP_TARGET.match(bare)
    if not found or ".." in bare.split("/"):
        return None
    if bare.startswith("$") and not tmpdir_ok:
        return None
    # After the root, literal only: `$TMPDIR/a/$X` with X=`..` leaves the folder.
    if re.search(r"[$`{}\[\]?*\\]", bare[found.end("first"):]):
        return None
    first = found.group("first").rstrip("*")
    if first and bare.startswith("$") and os.path.lexists("/" + first):
        return None
    return bare


def find_in_temp_only(cmd: str, start: int, aliases: dict[str, str], tmpdir_ok: bool, loops: dict[str, str]) -> bool:
    """The `find` at `start` deletes with `-delete` only, and every one of its start
    points is a temporary path. A second root (`find $TMPDIR/x ~ -delete`) or an
    `-exec` other than `rm` on the found files (`-exec rm -rf ~ \\;` acts on whatever
    it names) leaves the folder (review of 2026-12-01)."""
    end = start
    while end < len(cmd) and (cmd[end] not in ";&|\n" or (cmd[end] == ";" and cmd[end - 1] == "\\")):
        end += 1
    segment = cmd[start:end]
    try:
        tokens = shlex.split(segment, posix=False)
    except ValueError:
        return False
    if "find" not in tokens:
        return False
    # `-exec rm -rf {} +` deletes what find found, and nothing else: allowed. Any other
    # command, or rm with an operand of its own, is judged as before.
    for i, token in enumerate(tokens):
        if token in ("-exec", "-execdir", "-ok", "-okdir"):
            action = []
            for word in tokens[i + 1:]:
                if word in (";", "\\;", "+", "';'", '";"'):
                    break
                action.append(word)
            if not action or action[0] != "rm" or any(w != "{}" and not w.startswith("-") for w in action[1:]):
                return False
    # Following links (`-L`, `-H`, `-follow`) leads out of the folder; `-fprint`,
    # `-fprintf`, `-fls` write (and truncate) the file they name.
    if any(t in ("-L", "-H", "-follow", "-fprint", "-fprint0", "-fprintf", "-fls") for t in tokens):
        return False
    roots = []
    for token in tokens[tokens.index("find") + 1:]:
        if token == "-P" or token.startswith("-O"):
            continue
        if token.startswith(("-", "(", "!", "\\(")):
            break
        roots.append(token)
    return bool(roots) and all(temp_target(root, aliases, tmpdir_ok, loops) for root in roots)


def made_by_mktemp(arg: str, made: set[str]) -> bool:
    """`arg` is exactly a variable the command set to `$(mktemp …)`: `$T`, `"$T"`,
    `${T}`. What it deletes is what it has just created; if mktemp failed the
    variable is empty, and `rm -rf` of nothing or of `""` removes nothing. With a
    suffix it is not the same: `$T/x` with T empty is `/x`. Until 2026-12-01 the
    bare form was a block too: 28 of 98 `rm` blocks in three weeks of sessions on
    another machine, all of them the cleanup of a folder made two commands before."""
    m = re.fullmatch(r"""["']?\$\{?([A-Za-z_]\w*)\}?["']?""", arg)
    return bool(m) and not arg.startswith("'") and m.group(1) in made


def checked_payload_spans(text: str) -> list[tuple[int, int]]:
    """Where, in `text`, the single-quoted strings passed to a shell stand: `ssh h '…'`,
    `bash -c '…'`. `check_inline_shell` reads each of them as a command of its own,
    with the variables it sets; read again from outside, the `T=$(mktemp -d)` at the
    start of the string is not in command position, and `rm -rf $T'` picks up the
    closing quote. 2026-11-13 and 2026-11-27: a folder made by mktemp and removed on
    a Mac over ssh, denied three times. Single quotes only, and only the strings found
    verbatim: there the text the shell receives is exactly what is between them."""
    spans: list[tuple[int, int]] = []
    for payload in inline_shell_payloads(text):
        quoted = "'" + payload + "'"
        start = text.find(quoted)
        while start >= 0:
            spans.append((start, start + len(quoted)))
            start = text.find(quoted, start + 1)
    return spans


def check_rm(cmd: str, checked: list[tuple[int, int]] | None = None, inherited: bool = False) -> None:
    """`checked`: spans already judged as commands of their own (see checked_payload_spans).
    `inherited`: the line around `cmd` tainted TMPDIR (see check_inline_shell)."""
    names = TempNames(cmd, inherited)
    verdicts = Verdicts()
    # The string was judged alone, without the line around it: if the line sets
    # TMPDIR (`export TMPDIR=/; bash -c 'rm -rf $TMPDIR/home'`) or runs a source or
    # an eval, the shell that receives the string inherits what the string does not
    # show, and the outside reading stays (security review of the commit, 2026-12-01).
    if names.hard or names.opaque:
        checked = None
    for match in RM_ANY.finditer(cmd):
        if any(a < match.start("args") < b for a, b in checked or []):
            continue
        args = match.group("args")
        recursive = RM_RECURSIVE_FLAG.search(" " + args) is not None
        variable_only: str | None = None
        at = match.start("args")
        aliases, tmpdir_ok, made = names.aliases_at(at), names.tmpdir_ok(at), names.made_at(at)
        for arg in args.split():
            if (
                arg.startswith("-")
                or temp_target(arg, aliases, tmpdir_ok, names.loops)
                or made_by_mktemp(arg, made)
                or not DANGEROUS_RM_TARGET.match(arg)
            ):
                continue
            # A non-recursive rm on a variable has a limited reach: confirmation,
            # not block. Everything else (recursive, home, roots, globs) is a block.
            if not recursive and re.match(r"""^["']?[$\{]""", arg):
                variable_only = variable_only or arg
                continue
            deny(
                f"rm{' (recursive)' if recursive else ''} on an unsafe target: {arg!r}. "
                "Forbidden: variables ($HOME, $DIR...), ~, system roots, '.', '..', hidden globs (.*, .[!.]*) and '*'. "
                "Use a literal path relative to the project, or ask the user to delete by hand. "
                "(guardrail: filesystem-shell-secrets.md)"
            )
        if variable_only:
            verdicts.ask(
                f"rm on a variable ({variable_only!r}): the target depends on the value at execution "
                "time, and an empty variable or one with spaces deletes something else. Print the path, "
                "show it, and use the literal one. Confirm?"
            )
    for match in FIND_DELETE.finditer(cmd):
        if any(a < match.end() - 1 < b for a, b in checked or []):
            continue
        root = match.group("root") or "."
        at = match.start("root") if match.group("root") else match.start()
        # Below temporary paths the predicate selects among the session's own files.
        if root != "." and find_in_temp_only(cmd, cmd.index("find", match.start()), names.aliases_at(at), names.tmpdir_ok(at), names.loops):
            continue
        if root != "." and DANGEROUS_RM_TARGET.match(root):
            deny(f"find … -delete / -exec rm starting from {root!r}: recursive deletion on an unsafe target.")
        verdicts.ask(
            f"find … -delete / -exec rm starting from {root!r}: deletes everything the predicate selects. "
            "First the same find without -delete, shown to the user. Confirm?"
        )
    verdicts.settle()


CHANGE_DIRECTORY = re.compile(
    r"(?:^|[;&|({\n]\s*)(?:cd|pushd)\s+(?:--\s+)?(?P<dir>\"[^\"]*\"|'[^']*'|[^\s;&|()]+)"
)
# Where a `cd "$S"` leads when S hangs from `$TMPDIR`: the value is not on the
# line, but it is a temporary folder, and that is all the caller asks.
SOME_TEMP_FOLDER = "/tmp/_"


def directory_at(cmd: str, at: int, cwd: str, aliases: dict[str, str]) -> str | None:
    """The working directory at position `at`: `cwd`, moved by the `cd`s written
    before it. None when one of them goes somewhere the line does not say
    (`cd "$DIR"`, `cd -`): then nobody knows what a relative path means. A `cd`
    inside parentheses that have closed by then moved a subshell, not this one."""
    where: str | None = cwd
    for m in CHANGE_DIRECTORY.finditer(cmd):
        if m.end() > at:
            break
        depth = 0
        for c in cmd[m.end():at]:
            depth += (c == "(") - (c == ")")
            if depth < 0:
                break
        if depth < 0:
            continue
        raw = m.group("dir")
        target = raw.strip("\"'")
        variable = re.match(r"\$\{?([A-Za-z_]\w*)\}?(?P<rest>/.*)?$", target)
        if not raw.startswith("'") and variable:
            base = aliases.get(variable.group(1)) or (str(Path.home()) if variable.group(1) == "HOME" else None)
            if base is None:
                where = None
                continue
            target = (SOME_TEMP_FOLDER if base.startswith("$") else base) + (variable.group("rest") or "")
        elif target == "~" or target.startswith("~/"):
            target = os.path.expanduser(target)
        if target == "-" or re.search(r"[$`*?\[\]{}~]", target):
            where = None
        elif os.path.isabs(target):
            where = target
        elif where is not None:
            where = os.path.join(where, target)
    return where


def check_rm_outside_project(cmd: str, cwd: str, depth: int = 0) -> None:
    """Rule 5 for deletions: a recursive `rm` on a literal path outside the project.

    `check_rm` stops the targets nobody can read (`$X`, `~`, a root, a glob);
    a path written out in full passed whatever it named. Until 2026-12-01
    `rm -rf /home/user/Documents`, `rm -rf ../other-repo/storage` and
    `rm -rf /opt/app/data` asked nothing, while `Write` to the same places
    asked for a confirmation: of the two, the deletion is the one that cannot
    be undone. Seen in real use as `ssh host 'rm -rf /home/…/other-repo/models/…'`
    from a session of another project, and 21 times in three weeks of sessions
    on a machine without guardrail.

    Inside the project, in a worktree of the same repository and in the
    temporary folders nothing changes. A relative path is read from where the
    `cd`s on the line lead; if they lead somewhere unknown it is left alone, as
    before.

    Called once, on the whole command and last among the rules: it goes down
    into the strings passed to a shell by itself. Raised from inside one of them
    (`ssh host 'rm -rf /opt/x'; git push --force`), the confirmation would have
    answered before the rules that block the rest of the line had been read.
    """
    for payload in inline_shell_payloads(cmd) if depth < MAX_DEPTH else []:
        inner = shell_text(payload)
        try:
            for reading in dict.fromkeys((inner, unwrapped(inner))):
                check_rm_outside_project(reading, cwd, depth + 1)
        except Decision as found:
            raise Decision(
                found.verdict,
                f"inside a string passed to a shell ({payload[:70]!r}): {found.reason}",
            ) from None
    roots = [project_root(cwd)] if cwd else []
    session = os.environ.get("CLAUDE_PROJECT_DIR", "")
    if session:
        roots.append(project_root(session))
    roots = [root for root in roots if root is not None]
    if not roots:
        return
    names = TempNames(cmd)
    for match in RM_ANY.finditer(cmd):
        args = match.group("args")
        if RM_RECURSIVE_FLAG.search(" " + args) is None:
            continue
        where = directory_at(cmd, match.start("args"), cwd, names.aliases_at(match.start("args")))
        for arg in REDIRECT.sub(" ", args).split():
            raw = arg.strip("\"'")
            if not raw or arg.startswith("-") or re.search(r"[$`<>~]", raw):
                continue
            if not os.path.isabs(raw):
                if where is None:
                    continue
                raw = os.path.join(where, raw)
            path = Path(os.path.normpath(raw))
            if any(is_inside(path, base) for base in roots + temp_roots()):
                continue
            # Inside another worktree, not the worktree itself: removing a whole working
            # tree is `git worktree remove`, and its markers can be written by hand.
            if any(same_repository(path, root) and git_root(path) != path for root in roots):
                continue
            ask(
                f"recursive rm outside the project ({arg}; project: {roots[0]}). The home, other repos and "
                "the system directories are touched only on explicit request: list what is in there, show "
                "it, and let the user decide. Confirm? (guardrail: RULES-CORE.md 5)"
            )


# ---------------------------------------------------------------------------
# Bash: secrets and configuration
# ---------------------------------------------------------------------------

# `\.env(?:\.[\w-]+)*` takes the *whole* chain of suffixes: with a single
# segment `.env.azure.example` would stop at `.env.azure`, and the template
# exemption (anchored at the end) would never see `.example`.
# `.env` is a file name only if it starts there: in `process.env.HOME` and
# `os.environ` it is a piece of an identifier, and reading it as the file `.env.HOME`
# is the false positive of 2026-09-28 (9 times in a week). Before it there can be
# the start, `/`, a space, a quote, `=`, a shell separator; never a letter, `$`,
# `]`, `)` or `.`: in `containers[0].env[?name=='X']` (a JMESPath query of `az`,
# 2026-10-27 and 2026-11-08) `.env` is a field, not a file.
# A glob can stand in the chain: `.env.*.example` names templates only, and is one
# (2026-11-22: `grep -n REDIS_HOST .env.example .env.*.example` denied twice).
# `.env*` and `.env.*` stay secrets: the chain does not end in a template suffix.
# The glob can follow the name too: `.env*.example` names templates only
# (2026-12-15: `grep -rn ASSISTANT_ .env*.example` denied twice in one audit).
# Two identifiers are not key files: `Object.keys(x)` and `page.keyboard.press(…)`,
# where `.key` is the start of a name. Only those: `server.key2`, `deploy.keys`,
# `prod.keystore` stay secrets (review of 2026-12-01). 2026-11-09: a node script asked
# seven times as a "write to the secret file Object.key".
# `id_ed25519.pub` is the public half, made to be handed out: `cat ~/.ssh/id_ed25519.pub`
# was denied three times on 2026-12-07 and 2026-12-08 while a new machine was being
# given access. `id_ed25519`, `id_ed25519*` and `id_ed25519.pu?` stay secrets.
SECRET_FILE = re.compile(
    r"(?:[\w./~-]*/)?(?:(?<![^\s\"'=/(;&|{,<>:])\.env(?:rc)?[*?]*(?:\.[\w*?-]+)*(?![A-Za-z0-9])|\.secrets|\.netrc|\.pgpass|\.my\.cnf|\.htpasswd"
    r"|\.claude\.json|\.credentials\.json|credentials\.json|\.git-credentials|\.npmrc|\.pypirc"
    r"|\.aws/credentials|\.docker/config\.json|\.kube/config|gh/hosts\.yml|\.gnupg/[^\s\"']+"
    r"|[\w.-]+\.(?:pem|key|p12|pfx)(?!s\s*\(|board)|id_(?:rsa|ed25519|ecdsa|dsa)(?!\.pub\b))"
)
# Commands that print or transform the content of a file: the secret ends up
# in the session transcript, which stays on disk.
SECRET_READERS = re.compile(
    r"\b(cat|bat|tac|less|more|head|tail|nl|od|xxd|strings|grep|egrep|fgrep|rg|ag|awk|sed|cut|base64|jq|tee)\b"
)
SECRET_SOURCERS = re.compile(r"(?:^|[;&|]\s*)(?:source|\.)\s+\S")
# Commands whose first operand is an expression, not a file: in
# `grep "\.env" cases.jsonl` that `.env` is a regex and no secret is read.
PATTERN_COMMANDS = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "sed", "awk", "perl"}
# ...unless the pattern comes from a flag: then every operand is a file.
# Also in compound form (`sed -ne`, `grep -ve`, `awk -f`).
PATTERN_FLAGS = {"-e", "--regexp", "-f", "--file", "--expression"}
PATTERN_SHORT_FLAG = re.compile(r"-[a-zA-Z]*[ef]")

# Files that govern guardrail and Claude Code: modifying them from the shell is
# the way to work around a block without going through Write/Edit.
PROTECTED_PATH = re.compile(
    r"(?:^|[\s/\"'=])(?P<path>\.guardrail\.json|\.claude/settings(?:\.local)?\.json|\.claude/CLAUDE\.md"
    r"|\.claude/(?P<plugin>plugins|hooks|guardrail\.approvals)(?:/[^\s\"']*)?|\.claude/(?:commands|skills|agents|rules)(?:/[^\s\"']*)?)",
    re.I,  # on NTFS (WSL, /mnt/c) .GUARDRAIL.JSON is the same file
)
SHELL_WRITER_CMDS = re.compile(
    r"(?:^|[;&|(])\s*(?:sudo\s+)?(?:tee|cp|mv|rm|sed|perl|truncate|ln|install|chmod|chattr|dd|rsync|python3?|node)\b"
)

# Who writes, and *where*. Naming a path is not modifying it: `ls .claude/hooks/`
# reads, `cp .claude/hooks/x /tmp/` copies *from* there. The direction counts, that
# is which operands are the target of the write:
#   all      every operand (rm, tee, chmod: they are all targets)
#   last     only the last one (cp, mv, ln, rsync, install: the others are sources)
#   inplace  only if the in-place edit flag is there (sed -i, perl -pi)
#   of       only the of= operand (dd)
#   opaque   not inspectable from outside (python, node): all of them, to be safe
INLINE_CODE_FLAGS = {"-c", "-e", "--eval", "-p", "--print"}
WRITER_TARGETS = {
    "tee": "all", "rm": "all", "rmdir": "all", "shred": "all", "truncate": "all",
    "mkdir": "all", "touch": "all", "chmod": "all", "chown": "all", "chattr": "all",
    "cp": "last", "mv": "last", "ln": "last", "rsync": "last", "install": "last",
    "sed": "inplace", "perl": "inplace",
    "dd": "of",
    "python": "opaque", "python3": "opaque", "node": "opaque",
}
# What stands *before* the real command without being it: `sudo -u deploy rm x`,
# `FOO=1 tee y`, `timeout 60 grep …`, `do rm x`, `then tee y`.
#
# Keywords after which a command starts. Without them `for f in 1; do rm
# .guardrail.json; done` and `if true; then cp x .claude/hooks/y; fi` named `do` and
# `then` as the command, and the removal and the write passed (known since
# 2026-10-05, found again by the review of 2026-12-15). And a `grep 'a|b.key' $f`
# inside a loop had its pattern read as a file (2026-12-12).
# `(` too: the cut of the line does not split at a bare parenthesis, and in
# `( grep 'a|b.key' f )` it stood as the command.
SHELL_KEYWORDS = frozenset({"if", "then", "elif", "else", "while", "until", "do", "!", "{", "}", "("})
# `FOO=1`, `PATH+=:x`, `a[1]=x` in front of a command.
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=")


class Launcher(NamedTuple):
    values: frozenset[str] = frozenset()  # options that carry a value (it is not the command)
    positionals: int = 0  # fixed arguments before the command: the file of flock
    line: frozenset[str] = frozenset()  # options whose value is a command line (env -S, flock -c)
    line_is_arguments: bool = False  # that line is split into more arguments of the launcher (env -S)
    flags: str = ""  # the short options known to take no value and to leave the command as it is
    long_flags: frozenset[str] = frozenset()  # the same, with a long name


# Commands that only launch the command that follows them: in front of rm they do
# not change what is deleted. Each has its own options, not a common set: `sudo -n`
# takes no value and `nice -n` does, and with one set for all `sudo -n rm
# .guardrail.json` took rm for the value of -n and asked only about sudo. It is a
# list, and a list always has a hole: it covers the forms that are really written.
# A launcher missing here, in front of rm, hides it.
# `flags` and `long_flags` are the options known to take no value: with any other,
# whether the next word is its value cannot be told, and the command found is not
# trusted to be "launched as written" (see real_command). `sudo -i` and `-s` are
# left out on purpose: they run the command through a shell.
LAUNCHERS: dict[str, Launcher] = {
    "sudo": Launcher(
        frozenset({"-u", "-g", "-U", "-C", "-D", "-R", "-T", "-p", "-r", "-t", "-h", "--user", "--group", "--chdir", "--prompt", "--host"}),
        flags="nEHPSbkK", long_flags=frozenset({"--non-interactive", "--preserve-env", "--set-home", "--stdin"}),
    ),
    "doas": Launcher(frozenset({"-u", "-C"}), flags="n"),
    "command": Launcher(flags="p"),
    "builtin": Launcher(),
    "env": Launcher(
        frozenset({"-u", "-C", "-a", "--unset", "--chdir", "--argv0"}), line=frozenset({"-S", "--split-string"}), line_is_arguments=True,
        flags="i0v", long_flags=frozenset({"--ignore-environment", "--null", "--debug"}),
    ),
    "exec": Launcher(frozenset({"-a"}), flags="cl"),
    "nohup": Launcher(),
    "coproc": Launcher(),
    "setsid": Launcher(flags="wcf", long_flags=frozenset({"--wait", "--ctty", "--fork"})),
    "time": Launcher(frozenset({"-f", "-o", "--format", "--output"}), flags="pva", long_flags=frozenset({"--portability", "--verbose", "--append"})),
    "nice": Launcher(frozenset({"-n", "--adjustment"}), flags="0123456789"),
    "ionice": Launcher(frozenset({"-c", "-n", "-p", "-P", "-u", "--class", "--classdata", "--pid", "--pgid", "--uid"})),
    "stdbuf": Launcher(frozenset({"-i", "-o", "-e", "--input", "--output", "--error"})),
    "flock": Launcher(
        frozenset({"-w", "-E", "--timeout", "--wait", "--conflict-exit-code"}), positionals=1, line=frozenset({"-c", "--command"})
    ),
    "unshare": Launcher(frozenset({"-S", "-G", "-w", "-R", "--setuid", "--setgid", "--propagation", "--wd", "--root"})),
    "xargs": Launcher(
        # `--eof` and `--max-lines` are not here: their value is optional and only
        # attached (`--max-lines=2`), so the next word is already the command.
        frozenset({"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s", "--arg-file", "--delimiter",
                   "--max-args", "--max-procs", "--max-chars"}),
        flags="0rtx", long_flags=frozenset({"--null", "--no-run-if-empty", "--verbose", "--exit"}),
    ),
    "watch": Launcher(frozenset({"-n", "--interval"})),
    "busybox": Launcher(),
    "chroot": Launcher(frozenset({"--userspec", "--groups"}), positionals=1),
}
# `watch` hands its words to `sh -c`: behind it a quoted argument is shell text again,
# not the inert pattern of a grep (`watch grep 'a; rm -rf x' f` runs the rm).
SHELL_STRING_LAUNCHERS = frozenset({"watch"})
# `timeout` has a mandatory duration between itself and the command: without
# skipping it, `timeout 60 grep -o "process\.env" bin` takes 60 as the command and
# the pattern as a file. False positive of 2026-09-28.
DURATION = re.compile(r"\d+(?:\.\d+)?[smhd]?")
TIMEOUT_VALUE_FLAGS = {"-s", "-k", "--signal", "--kill-after"}
TIMEOUT_KNOWN_OPTIONS = TIMEOUT_VALUE_FLAGS | {"--preserve-status", "--foreground", "-v", "--verbose"}


def after_timeout(tokens: list[str], index: int) -> int:
    """The index of the command that `timeout` launches: after its options and the duration."""
    while index < len(tokens) and tokens[index].startswith("-"):
        index += 2 if tokens[index] in TIMEOUT_VALUE_FLAGS else 1
    if index < len(tokens) and (DURATION.fullmatch(tokens[index]) or tokens[index].startswith("$")):
        index += 1
    return index


def command_prints(args: list[str]) -> bool:
    """`command -v rm`, `-V`, `-pv`: prints where the command is, does not launch it."""
    for arg in args:
        if not arg.startswith("-") or arg == "--":
            return False
        if re.fullmatch(r"-[pvV]*[vV][pvV]*", arg):
            return True
    return False


def after_launcher_options(tokens: list[str], index: int, spec: Launcher) -> tuple[list[str], int, bool]:
    """The index of the command a launcher launches: after its options, the values
    they carry and its fixed arguments. If an option carries a command line
    (`flock f -c 'rm -rf x'`), the line takes the place of the options. For env the
    line is split into more arguments of env itself (`env -S '-u X rm -rf x'`), and
    its options go on being read from there (security review of the commit,
    2026-12-15).

    The third value is false when the words were not all read for sure: a line was
    unpacked, or a long option is not a name this table knows. Launchers take any
    unambiguous beginning of a long name (`env --split=…` is `--split-string`), and
    whether an unknown one carries a value cannot be told here."""
    short = {v[1] for v in spec.values if len(v) == 2}
    line_short = {v[1] for v in spec.line if len(v) == 2}
    positionals, options, n = spec.positionals, True, len(tokens)
    sure = True

    def split_line(value: str) -> list[str]:
        try:
            return shlex.split(value)
        except ValueError:
            return value.split()

    while index < n:
        word = tokens[index]
        if options and word == "--":
            options = False
            index += 1
        elif options and word.startswith("-") and len(word) > 1:
            base, equals, value = word.partition("=")
            if base in spec.line:
                if not equals:
                    value = tokens[index + 1] if index + 1 < n else ""
                    index += 1
                tokens = split_line(value) + tokens[index + 1:]
                if not spec.line_is_arguments:
                    return tokens, 0, False
                index, n, sure = 0, len(tokens), False
                continue
            if base in spec.values:
                index += 1 if equals else 2
            elif word[1] != "-" and (k := next((x for x, ch in enumerate(word[1:]) if ch in short or ch in line_short), None)) is not None:
                last = k == len(word) - 2
                if any(ch not in spec.flags for ch in word[1:k + 1]):
                    sure = False
                if word[k + 1] in line_short:
                    # `env -iS 'rm -rf x'`, `env -iS'rm -rf x'`: the line rides in a
                    # cluster of options (security review of the commit, 2026-12-15).
                    value = (tokens[index + 1] if index + 1 < n else "") if last else word[k + 2:]
                    tokens = split_line(value) + tokens[index + (2 if last else 1):]
                    if not spec.line_is_arguments:
                        return tokens, 0, False
                    index, n, sure = 0, len(tokens), False
                    continue
                # `-nu deploy`: the last letter with a value takes the next word; if it
                # is not the last, the value is attached (`-n10`).
                index += 2 if last else 1
            else:
                # An option the table does not know, long or short: whether the next
                # word is its value cannot be told (`env -a watch grep …` launches
                # grep under the name watch; an unknown one could do the opposite).
                known = base in spec.long_flags if word.startswith("--") else all(ch in spec.flags for ch in word[1:])
                if not known:
                    sure = False
                index += 1
        elif positionals > 0:
            positionals -= 1
            index += 1
        else:
            break
    return tokens, min(index, n), sure


def real_command(tokens: list[str]) -> tuple[list[str], bool]:
    """The real command with its arguments, stripped of what stands before it:
    keywords (`then`, `do`, `{`, `!`), assignments (`FOO=1`, `PATH+=x`) and launchers
    (`sudo -u deploy`, `nice -n 10`, `timeout 60`, `env -i -u HOME`, `flock f`…), each
    with its own options. Empty when there is no command (`FOO=1`, `sudo -v`).

    The second value says the command is launched as it is written: no launcher in
    front of it hands its words to a shell (`watch`), none had a command line
    unpacked (`env -S '…'`, `flock -c '…'`) and none has a long option this table
    does not know. Only then are its words what the program receives, and the
    result the tail of `tokens`."""
    tokens = list(tokens)
    plain = True
    index = 0
    while index < len(tokens):
        word = tokens[index]
        if word in SHELL_KEYWORDS or ASSIGNMENT.match(word):
            index += 1
            continue
        name = os.path.basename(word)
        if name == "timeout":
            start = index + 1
            index = after_timeout(tokens, start)
            if any(w.startswith("-") and w.partition("=")[0] not in TIMEOUT_KNOWN_OPTIONS for w in tokens[start:index]):
                plain = False
            continue
        spec = LAUNCHERS.get(name)
        if spec is None or (name == "command" and command_prints(tokens[index + 1:])):
            break
        if name in SHELL_STRING_LAUNCHERS:
            plain = False
        tokens, index, sure = after_launcher_options(tokens, index + 1, spec)
        plain = plain and sure
    return tokens[index:], plain


def without_prefixes(tokens: list[str]) -> list[str]:
    """The real command with its arguments: see `real_command`."""
    return real_command(tokens)[0]


class ShellWord(NamedTuple):
    start: int
    end: int
    value: str  # without its quotes; what the shell expands (`$X`, `$(…)`) stays as written


class ShellCommand(NamedTuple):
    start: int  # of its first word or redirection
    end: int
    words: tuple[ShellWord, ...]
    after_paren: bool  # a `)` stands before it: `case x in a) rm …`
    here: str | None  # the here-string it receives, `<<< '…'`

    @property
    def values(self) -> list[str]:
        return [word.value for word in self.words]


class _Unclosed(Exception):
    """The text ends inside a quote or a substitution, or nests too many of them."""


_BARE_RUN = re.compile(r"[^\s;&|()<>'\"\\$`#]+")
_DOUBLE_RUN = re.compile(r"[^\"\\$]+")
_REDIRECT_OPERATOR = re.compile(r"&>>?|<<<|<<-?|<>|<&|>>|>&|>\||<|>")
_SEPARATOR = re.compile(r"&&|\|\||\|&|;;&?|;&|[;&|\n]")
MAX_NESTING = 40
# The commands that run what they read on stdin as shell code.
READS_SHELL = frozenset({"bash", "sh", "zsh", "dash", "ksh", "ash", "source", ".", "eval"})
# Those that hand it to a command named among their words: `docker exec -i c bash`.
HANDS_STDIN_ON = frozenset({"ssh", "docker", "podman", "kubectl", "su", "runuser", "wsl", "wsl.exe"})


def runs_its_stdin(values: list[str]) -> bool:
    """Does the command run as shell code what it reads: `bash`, `ssh host`, `ssh host bash -s`?"""
    command = without_prefixes(values)
    if not command:
        return False
    name = os.path.basename(command[0])
    if name in READS_SHELL:
        return True
    if name not in HANDS_STDIN_ON:
        return False
    if name == "ssh" and not ssh_command(command[1:]):
        return True
    return any(os.path.basename(v.split()[0]) in SHELL_INTERPRETERS for v in command[1:] if v.strip())


def ssh_command(args: list[str]) -> list[str]:
    """What `ssh [options] host …` runs on the other machine; empty for a login shell."""
    index = 0
    while index < len(args) and args[index].startswith("-"):
        index += 2 if args[index] in SSH_VALUE_FLAGS else 1
    rest = args[index + 1:]
    return rest[1:] if rest[:1] == ["--"] else rest


class _Heredoc(NamedTuple):
    tag: str
    quoted: bool
    indented: bool  # `<<-`
    pipeline: int
    since: int  # the command that opens it, among those of its level


class _Scanner:
    """Reads a line the way the shell does: see shell_commands."""

    def __init__(self, text: str):
        self.text = text
        self.commands: list[ShellCommand] = []

    def single(self, i: int, ansi: bool = False) -> int:
        """After the `'` that closes the string whose content starts at `i`."""
        while True:
            close = self.text.find("'", i)
            if close < 0:
                raise _Unclosed
            slashes = 0
            while ansi and close - slashes > i and self.text[close - slashes - 1] == "\\":
                slashes += 1
            if slashes % 2 == 0:
                return close + 1
            i = close + 1

    def braces(self, i: int, depth: int, around: tuple) -> int:
        """After the `}` that closes the `${` whose content starts at `i`."""
        if depth > MAX_NESTING:
            raise _Unclosed
        while i < len(self.text):
            c = self.text[i]
            if c == "}":
                return i + 1
            if c == "\\":
                i += 2
            elif c == "'":
                close = self.text.find("'", i + 1)
                i = close + 1 if close >= 0 else i + 1
            elif c == '"':
                i = self.double(i + 1, depth, around, [])
            elif c == "$" and self.text[i + 1:i + 2] in ("(", "{"):
                i = self.expansion(i, depth, around)
            else:
                i += 1
        raise _Unclosed

    def expansion(self, i: int, depth: int, around: tuple) -> int:
        """After the `$(…)` or `${…}` that starts at `i`."""
        read = self.line if self.text[i + 1] == "(" else self.braces
        return read(i + 2, depth + 1, around)

    def double(self, i: int, depth: int, around: tuple, value: list[str]) -> int:
        """After the `"` that closes the string whose content starts at `i`."""
        text = self.text
        while i < len(text):
            c = text[i]
            if c == '"':
                return i + 1
            if c == "\\":
                value.append(text[i + 1:i + 2] if text[i + 1:i + 2] in ('"', "\\", "$", "`") else text[i:i + 2])
                i += 2
            elif c == "$" and text[i + 1:i + 2] in ("(", "{"):
                end = self.expansion(i, depth, around)
                value.append(text[i:end])
                i = end
            elif c == "$":
                value.append(c)
                i += 1
            else:
                end = _DOUBLE_RUN.match(text, i).end()
                value.append(text[i:end])
                i = end
        raise _Unclosed

    def heredoc_end(self, i: int, heredoc: _Heredoc, depth: int, around: tuple) -> int:
        """After the closing tag of a heredoc whose body starts at `i`; `i` itself if it
        does not close. With a bare tag the shell runs the `$(…)` of the body."""
        close = re.compile(r"^[ \t]*" + re.escape(heredoc.tag) + r"[ \t\r]*$", re.M).search(self.text, i)
        if close is None:
            return i
        if not heredoc.quoted:
            at = self.text.find("$(", i, close.start())
            while at >= 0:
                end = at + 2
                if self.text[at - 1] != "\\":
                    try:
                        end = self.expansion(at, depth, around)
                    except _Unclosed:
                        pass
                at = self.text.find("$(", end, close.start())
        return close.end()

    def line(self, i: int, depth: int = 0, around: tuple = (), array: bool = False) -> int:
        """Reads commands from `i` to the end or, in a substitution, to its `)`. `around`:
        the words so far of the commands this substitution is an argument of. `array`:
        the words of `X=(…)`, which are not commands."""
        if depth > MAX_NESTING:
            raise _Unclosed
        text = self.text
        words: list[ShellWord] = []
        value: list[str] = []
        start = begin = -1  # of the word, of the command
        opened = pipeline = 0
        cases: list[bool] = []  # the open `case`s: is the pattern of a branch still to be closed?
        patterns = len(self.commands)  # where the patterns of a `case` branch would start
        level: list[tuple[int, list[str]]] = []  # the commands of this level, with their pipeline
        heredocs: list[_Heredoc] = []
        after_paren = False
        target = here = None  # the redirection the next word belongs to; the here-string

        def end_word(at: int) -> None:
            nonlocal start, value, target, here
            if start < 0:
                return
            word = "".join(value)
            if target is None:
                words.append(ShellWord(start, at, word))
            elif target in ("<<", "<<-"):
                quoted = any(c in "'\"\\" for c in text[start:at])
                heredocs.append(_Heredoc(word, quoted, target == "<<-", pipeline, len(level)))
            elif target == "<<<":
                here = word
            start, value, target = -1, [], None

        def end_command(at: int) -> None:
            nonlocal words, after_paren, target, begin, patterns, here
            end_word(at)
            if len(words) > 2 and words[0].value == "function":  # `function f { rm …`
                words = words[2:]
                begin = words[0].start
            if words and not array:
                self.commands.append(ShellCommand(begin, at, tuple(words), after_paren, here))
                values = [w.value for w in words]
                level.append((pipeline, values))
                first = next((v for v in values if v not in SHELL_KEYWORDS), "")
                if first == "case":
                    cases.append(True)
                    patterns = len(self.commands)
                elif first == "esac" and cases:
                    cases.pop()
                after_paren = False
            words, target, begin, here = [], None, -1, None

        try:
            while i < len(text):
                c = text[i]
                if begin < 0 and c not in " \t\r\n;&|()#":
                    begin = i
                if c in " \t\r":
                    end_word(i)
                    i += 1
                elif c in "<>" or (c == "&" and text[i + 1:i + 2] == ">"):
                    begin = i if begin < 0 else begin
                    if c != "&" and text[i + 1:i + 2] == "(":
                        start = i if start < 0 else start
                        end = self.line(i + 2, depth + 1, around)
                        value.append(text[i:end])
                        i = end
                        continue
                    if start >= 0 and "".join(value).isdigit():
                        start, value = -1, []  # `2>`: the descriptor
                    end_word(i)
                    target = _REDIRECT_OPERATOR.match(text, i).group()
                    i += len(target)
                elif c in ";&|\n":
                    end_command(i)
                    separator = _SEPARATOR.match(text, i).group()
                    i += len(separator)
                    if separator not in ("|", "|&"):
                        pipeline += 1
                    if separator.startswith((";;", ";&")) and cases:
                        cases[-1], patterns = True, len(self.commands)
                    if separator != "\n":
                        after_paren = False
                    for heredoc in heredocs if separator == "\n" else ():
                        receivers = [v for p, v in level[heredoc.since:] if p == heredoc.pipeline]
                        if not any(runs_its_stdin(v) for v in (*receivers, *([w.value for w in ws] for ws in around))):
                            i = self.heredoc_end(i, heredoc, depth, around)
                    if separator == "\n":
                        heredocs = []
                elif c == "(" and start >= 0 and value and value[-1].endswith("=") and ASSIGNMENT.fullmatch("".join(value)):
                    end = self.line(i + 1, depth + 1, around, array=True)
                    value.append(text[i:end])
                    i = end
                elif c == "(":
                    end_command(i)
                    opened += 1
                    i += 1
                elif c == ")":
                    end_command(i)
                    i += 1
                    if opened:
                        opened -= 1
                    elif cases and cases[-1]:
                        del self.commands[patterns:]  # `a|b)`: patterns, not commands
                        cases[-1] = False
                    elif depth and not cases:
                        return i
                    after_paren = True
                elif c == "#" and start < 0:
                    newline = text.find("\n", i)
                    i = len(text) if newline < 0 else newline
                else:
                    start = i if start < 0 else start
                    inside = (*around, words) if c in '"$' and words else around
                    following = text[i + 1:i + 2]
                    if c == "'":
                        end = self.single(i + 1)
                        value.append(text[i + 1:end - 1])
                        i = end
                    elif c == '"':
                        i = self.double(i + 1, depth, inside, value)
                    elif c == "\\":
                        value.append(following.replace("\n", ""))
                        i += 2
                    elif c == "$" and following == "'":
                        end = self.single(i + 2, ansi=True)
                        value.append(_ansi_text(text[i + 2:end - 1]))
                        i = end
                    elif c == "$" and following == '"':
                        i = self.double(i + 2, depth, inside, value)
                    elif c == "$" and following in ("(", "{") and following:
                        end = self.expansion(i, depth, inside)
                        value.append(text[i:end])
                        i = end
                    elif (run := _BARE_RUN.match(text, i)) is not None:
                        value.append(run.group())
                        i = run.end()
                    else:
                        value.append(c)
                        i += 1
            if depth:
                raise _Unclosed
            return i
        finally:
            # Also when a quote does not close: what came before it is a command.
            end_command(min(i, len(text)))


_ANSI_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|([0-7]{1,3})|(.))", re.S)
_ANSI_VALUES = {"n": "\n", "t": "\t", "r": "\r"}


def _ansi_text(raw: str) -> str:
    """The text of `$'a\\nb'`, `$'\\x72m'`."""
    def value(m: re.Match) -> str:
        if m[4]:
            return _ANSI_VALUES.get(m[4], m[4])
        return chr(int(m[1] or m[2], 16) if m[1] or m[2] else int(m[3], 8))
    return _ANSI_ESCAPE.sub(value, raw)


@functools.lru_cache(maxsize=256)
def shell_commands(text: str) -> tuple[ShellCommand, ...]:
    """The simple commands of `text`, with the position of each word and without the
    redirections, in the order they are written.

    Quotes, escapes, comments and nested `$(…)`, `<(…)` are followed as the shell does,
    also inside double quotes: a command in a substitution is in the list, and the
    command around it goes on after the `)`. The words of an array, the patterns of a
    `case` and the body of a heredoc that no shell receives are not commands. Where
    the text stops making sense (an unclosed quote) the list ends with what was read
    before: whoever uses it may only add to a judgement, never take away."""
    scanner = _Scanner(text)
    try:
        scanner.line(0)
    except (_Unclosed, RecursionError):
        pass
    return tuple(scanner.commands)


PRIVILEGED = frozenset({"sudo", "doas"})
FIND_EXEC = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
# The rules know these in front of a command, and a loop is recognized by its `do`.
KNOWN_IN_FRONT = frozenset({"do", "then", "else", "{"})
# The commands some rule looks for by their position, and those that move a relative path.
POSITION_MATTERS = frozenset({"cd", "pushd", "rm", "unlink", "shred", "find", "eval", "ssh", "bash", "sh", "zsh", "dash", "ksh", "ash"})
_SUBSTITUTION = re.compile(r"[$<>]\(|`")
_PUNCTUATION = re.compile(r"[\s;&|()<>]")


def plain_command(values: list[str]) -> tuple[list[str], int | None]:
    """The real command of `values` and how many words stand before it; None instead of
    the number if its words are not those of the line (`env -S '…'`, `watch '…'`)."""
    command, _ = real_command(values)
    skipped = len(values) - len(command)
    if skipped < 0 or command != values[skipped:]:
        return command, None
    if any(os.path.basename(v) in SHELL_STRING_LAUNCHERS and _in_command_position(values, n) for n, v in enumerate(values[:skipped])):
        return command, None
    return command, skipped


def _in_command_position(values: list[str], n: int) -> bool:
    """Is the word `n` run, and not an assignment or the value of an option in front?"""
    return ASSIGNMENT.match(values[n]) is None and real_command([*values[:n], "x"])[0] == ["x"]


def privileged(values: list[str]) -> bool:
    """Does the command go through `sudo` or `doas`? Not `SUDO=/usr/bin/sudo`, not
    `flock /tmp/sudo ls`, and not the word alone, which runs nothing."""
    return any(os.path.basename(v) in PRIVILEGED and _in_command_position(values, n) for n, v in enumerate(values[:-1]))


def program_name(name: str) -> str:
    return os.path.basename(name) if name.startswith(SYSTEM_PROGRAMS) else name


def unwrapped(text: str) -> str:
    """`text` with its commands written plainly: without the keywords, assignments and
    launchers in front, and with the program by its bare name. `sudo` and `doas` stay,
    as `sudo`. The same text if no command that a rule looks for is written otherwise.

    The rules on deletions and shells find a command by a regex that lists what may
    stand before it, and every word missing from the list was a hole: up to 0.13.4
    `rm -rf "$X"` was denied, and passed after `if`, `!`, `nice`, `command -p`, a `case`
    pattern, `FOO="a b"`, or written `/bin/rm`, `\\rm`, `'rm'` (PR #3, whose 108 cases
    showed 60 still open on 2026-12-22). real_command already knows what stands before
    a command. Here it rewrites the line, and check_shell_line judges both readings:
    this one can only add a block or a confirmation.

    The commands inside a substitution have changes of their own, so no change covers
    a substitution: the first draft did, and ate the characters that followed."""
    edits: list[tuple[int, int, str, int]] = []  # start, end, new text, end of the command
    matters = False
    for shell_command in shell_commands(text):
        words, values = shell_command.words, shell_command.values
        command, skipped = plain_command(values)
        if not command:
            continue
        name = program_name(command[0])
        sudo = "sudo " if privileged(values) else ""
        front = values if skipped is None else values[:skipped]
        # `… | xargs bash -c` is not `… | bash`: the pipe carries arguments, not code.
        lead = "; " if shell_command.after_paren or any(os.path.basename(v) == "xargs" for v in front) else ""
        start, end = shell_command.start, shell_command.end
        if name == "trap" and command[1:2] and command[1][:1] not in ("", "-"):
            further = [c for c in shell_commands(command[1]) if _goes_further(c.values)]
            if further:
                edits.append((start, start, "".join(f"; {unwrapped(command[1][c.start:c.end])} " for c in further) + "; ", end))
                matters = True
            continue
        if skipped is None:
            # `env -S 'rm -rf x'`, `watch 'rm -rf x'`: the string is a line of its own.
            plain = lead + sudo + unwrapped(" ".join([name, *command[1:]]))
            replaced = _SUBSTITUTION.search(text, start, end) is None
            edits.append((start, end, plain, end) if replaced else (start, start, plain + " ; ", end))
            matters = True
            continue
        if name == "find" and any(v == "-delete" or v in FIND_EXEC for v in command):
            if text[:start].rstrip(" \t").endswith("\n"):
                lead = "; "  # FIND_DELETE does not look at the start of a line: it may be quoted text
            found = _plain_find(text, words[skipped:], command)
            edits += [(*edit, end) for edit in found]
            matters = matters or bool(found)
        word = words[skipped]
        if _PUNCTUATION.search(name):
            name = text[word.start:word.end]
        if values[0] in KNOWN_IN_FRONT and not sudo:
            lead += values[0] + " "
        inner = [w.end for w in words[:skipped] if _SUBSTITUTION.search(text, w.start, w.end)]
        if inner:
            # ` (`, not `; `: after `S=$(mktemp -d) nice rm -rf $S` the S of the rm is the old one.
            start, lead = inner[-1], " ("
        if lead + sudo + name != text[start:word.end]:
            edits.append((start, word.end, lead + sudo + name, end))
            matters = matters or bool(sudo) or name in POSITION_MATTERS
    return _edited(text, edits) if matters else text


_OWN_VARIABLE = re.compile(r"\$\{?(?!HOME\b)[A-Za-z_]\w*\}?(?:/|$)")


def _goes_further(values: list[str]) -> bool:
    """Of the string of a `trap`: is it more than the cleanup of what the script made?

    `trap 'rm -rf "$T"' EXIT` stands in every script with a temporary folder, often
    before T is set or after an assignment the rules do not follow: read as a command
    it would be denied. What is read is a deletion by name (`~`, `$HOME/x`), a sudo."""
    command = plain_command(values)[0]
    if privileged(values):
        return True
    name = program_name(command[0]) if command else ""
    if name == "rm" and RM_RECURSIVE_FLAG.search(" " + " ".join(command[1:])) is None:
        return False
    if name in ("rm", "find"):
        targets = [v for v in command[1:] if not v.startswith("-")]
        return not all(_OWN_VARIABLE.match(v) for v in (targets[:1] if name == "find" else targets))
    return name in POSITION_MATTERS


def _edited(text: str, edits: list[tuple[int, int, str, int]]) -> str:
    """`text` with the changes made; one that falls inside another goes on a line of its
    own at the end, with the rest of its command."""
    pieces, rest, at = [], [], 0
    for start, end, plain, command_end in sorted(edits, key=lambda e: (e[0], -e[1])):
        if start < at:
            rest.append("\n" + plain + text[end:command_end])
            continue
        pieces += [text[at:start], plain]
        at = end
    return "".join([*pieces, text[at:], *rest])


def _plain_find(text: str, words: tuple[ShellWord, ...], values: list[str]) -> list[tuple[int, int, str]]:
    """The changes that let the rule on `find` read a whole one: `-execdir command rm` as
    `-exec rm`, the `\\;` that ends an action as `+`, and the separators in a quoted
    pattern (`-regex '.*\\(a\\|b\\)'`) as `_`. The rule stops at the first `;` or `|`."""
    edits: list[tuple[int, int, str]] = []
    at = 0
    while at < len(values):
        word, value = words[at], values[at]
        raw = text[word.start:word.end]
        at += 1
        if value in FIND_EXEC:
            stop = next((n for n in range(at, len(values)) if values[n] in (";", "+")), len(values))
            action = values[at:stop]
            command, _ = real_command(action)
            skipped = len(action) - len(command)
            if command and command == action[skipped:]:
                name = program_name(command[0])
                sudo = "sudo " if privileged(action) else ""
                if (sudo or name == "rm") and (value, action[0]) != ("-exec", name):
                    edits.append((word.start, words[at + skipped].end, f"-exec {sudo}{name}"))
            at = stop
        elif value == ";":
            edits.append((word.start, word.end, "+"))
        elif _SUBSTITUTION.search(raw) is None and re.search(r"[;&|()\n]", raw):
            edits.append((word.start, word.end, re.sub(r"[;&|()\n]", "_", raw)))
    return edits


def shell_strings(text: str, remote: bool = True) -> list[str]:
    """The strings the line passes to a shell, found command by command: `bash -c '…'`
    with any options (`-euo pipefail -c`), `eval …`, `ssh host …`, `bash <<< '…'`,
    also as the action of a `find -exec`. See inline_shell_payloads."""
    found: list[str] = []
    for shell_command in shell_commands(text):
        found += strings_of(plain_command(shell_command.values)[0], shell_command.here, remote)
    return found


def strings_of(command: list[str], here: str | None = None, remote: bool = True) -> list[str]:
    """The strings one command, written plainly, passes to a shell."""
    found: list[str] = []

    def read(command: list[str], here: str | None = None) -> None:
        if not command:
            return
        name, args = os.path.basename(command[0]), command[1:]
        if name in SHELL_INTERPRETERS:
            index, code = 0, False
            while index < len(args) and args[index][:1] in ("-", "+") and len(args[index]) > 1:
                option = args[index]
                index += 1
                if option == "--":
                    break
                if option in SHELL_OPTIONS_WITH_ARGUMENT:
                    index += 1
                elif not option.startswith("--"):
                    code = code or (option[0] == "-" and "c" in option)
                    if option[-1] in "oO":
                        index += 1
            if code and index < len(args):
                found.append(args[index])
            elif here is not None and shell_operand(args) == "-":
                found.append(here)
        elif name == "eval" and args:
            found.append(" ".join(args))
        elif name == "ssh" and remote and (rest := ssh_command(args)):
            found.append(" ".join(rest))
        elif name == "find":
            at = 0
            while at < len(args):
                at += 1
                if args[at - 1] in FIND_EXEC:
                    stop = next((n for n in range(at, len(args)) if args[n] in (";", "+")), len(args))
                    read(without_prefixes(args[at:stop]))
                    at = stop

    read(command, here)
    return found


def joined_lines(text: str) -> str:
    """`text` with the lines that a `\\` continues made one, as the shell does: not after
    `\\\\`, an escaped backslash, and not in a comment, which ends with its line.
    `echo a #\\` newline `rm .guardrail.json` was read as one comment (PR #3). In a
    single-quoted string, where the shell keeps both characters, a space stands for
    them: the text of `sed 'a\\` newline `…'` is not a command. The body of a heredoc
    does not count for the quotes."""
    bodies = {m.start("body"): m.end("body") for m in HEREDOC.finditer(text)} if "<<" in text else {}
    pieces: list[str] = []
    state, i, start = "", 0, 0
    while i < len(text):
        if state != "'" and (end := bodies.get(i, i)) > i:
            state, i = "", end
            continue
        c = text[i]
        if c == "\\" and state != "#":
            if text[i + 1:i + 2] == "\n":
                # `r\\` newline `m` is rm. Elsewhere a space, like the other reading: the same text.
                glued = state != "'" and text[i - 1:i].strip() and text[i + 2:i + 3].strip()
                pieces.append(text[start:i] + ("" if glued else " "))
                start = i + 2
                i += 2
            else:
                i += 1 if state == "'" else 2
            continue
        if state == "#":
            state = "" if c == "\n" else state
        elif state == "'":
            state = "" if c == "'" else state
        elif not state and text.startswith("$'", i):
            try:
                i = _Scanner(text).single(i + 2, ansi=True)
            except _Unclosed:
                break
            continue
        elif c == '"':
            state = "" if state else c
        elif not state and c == "'":
            state = c
        elif not state and c == "#" and (i == 0 or text[i - 1] in " \t\n;&|()"):
            state = c
        i += 1
    return "".join(pieces) + text[start:]


IN_PLACE_FLAG = re.compile(r"^--in-place|^-[a-zA-Z]*i")
# Code (Python, JavaScript) that writes, deletes or moves files. Deliberately
# broad: a false alarm here only falls back to the cautious behaviour of before.
# `dumps(` stays out: `json.dumps`, `pickle.dumps`, `yaml.dump` without a stream
# produce a string, they do not touch files. On 2026-10-17 a `print(json.dumps(d))`
# on a plugin file that was only read was denied as a write.
CODE_WRITES = re.compile(
    r"\b(?:write\w*|append\w*|dump(?!s\s*\()\w*|save\w*|unlink\w*|rename\w*|rm\w*|remove\w*|copy\w*|cp\w*|move\w*"
    r"|symlink\w*|link\w*|mkdir\w*|makedirs|truncate\w*|chmod\w*|chown\w*|utime\w*|touch|replace|extract\w*"
    r"|urlretrieve|createWriteStream)\s*\("
    r"|\bopen\w*\s*\([^\n]*?['\"][rbt]*[wax+][rwabxt+]*['\"]"
    r"|\bO_(?:WRONLY|RDWR|CREAT|TRUNC|APPEND)\b|\bshutil\b|\bfs\.promises\b"
)
# Code that launches processes: there a string can become a shell command
# (`os.system("rm -rf …")`, `execSync(…)`), and the shell rules must see it.
# No `\b` in front: `asyncio.create_subprocess_shell` and `os.execvp` count.
# Dynamic access (`getattr(os, 'sys' + 'tem')`, `__import__`, `eval`) counts
# as a launch: from outside nobody knows what it calls. It is still a blacklist,
# and protects from an agent that makes a mistake, not from one looking for the hole.
SPAWNS_PROCESS = re.compile(
    r"(?:subprocess|child_process|Open3|getattr|__import__|importlib|builtins|process\.binding)"
    r"|(?:system|popen|exec\w*|spawn\w*|shell_exec|passthru|proc_open|eval|Function|globals)\s*\("
)
# `node -e '…'`, `python3 -c "…"`: the code passed as a string, whole. The
# regex finds the candidates; whether node or python really are the command is
# decided by `final_command`, which reads the line with its quotes (see judge_inline_code).
# Options may come before the flag, also those with their value in the next word:
# `python3 -u -W ignore -c`, `python3 -X dev -c`, `node -r ./setup.js -e`,
# `node --require m --input-type=module -e`. Until 2026-12-14 a value read as a
# word that is no option, and the code after it was never judged. `-m` stays out:
# after it the `-c` belongs to the module.
_PY_VALUE_OPTIONS = r"-[WX]|--check-hash-based-pycs"
_NODE_VALUE_OPTIONS = (
    r"-[rC]|--require|--import|--loader|--experimental-loader|--conditions|--input-type"
    r"|--env-file|--title|--disable-warning"
)
_OPTION_WORD = r"""-[^\s'"();<>|&]+"""
_OPTION_VALUE = r"""(?:'[^']*'|"[^"]*"|[^\s'"();<>|&-][^\s'"();<>|&]*)"""
INLINE_CODE = re.compile(
    rf"\b(?:node\s+(?:(?:{_NODE_VALUE_OPTIONS})\s+{_OPTION_VALUE}\s+|{_OPTION_WORD}\s+)*?(?:-[ep]+|--eval|--print)"
    rf"|python[\d.]*\s+(?:(?:{_PY_VALUE_OPTIONS})\s+{_OPTION_VALUE}\s+|{_OPTION_WORD}\s+)*?-[a-zA-Z]*c)"
    r"""\s+(?P<code>'[^']*'|"(?:[^"\\]|\\.)*")"""
)
CODE_FLAG = re.compile(r"-[ep]+|--eval|--print|-[a-zA-Z]*c")
SHELL_PUNCTUATION = frozenset("();<>|&")


def real_segments(text: str, whole: bool = False) -> list[str] | None:
    """The segments of `text` split by the *real* separators: `;`, `|`, `&`, `(`, `)` or
    newline outside quotes, escapes and comments. Inside a segment, quoted or escaped
    punctuation (`";"`, `\\>`) becomes `_`, so that nobody later mistakes it for an
    operator: shlex in posix mode strips the quotes, and `";"` would become `;` again.

    With `whole` the line is not split: one segment, in which the only punctuation
    left is the real one. It is for whoever must read an operator that contains a
    separator, like `>|` and `>&`.

    A `\\` outside quotes takes the following character with it, newline included:
    `bash -s \\` newline `python3` is a single command, bash. A `#` at the start of
    a word opens a comment up to the newline, and there nothing is an operator.
    None if `text` ends inside a string, an escape or a comment: whoever asks about
    the commands of a line that does not close knows nothing.
    """
    segments: list[str] = []
    current: list[str] = []
    state = ""  # "" outside, "'" or '"' inside a string, "#" in a comment
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if state == "#":
            if c == "\n":
                state = ""
                if whole:
                    current.append(c)
                else:
                    segments.append("".join(current))
                    current = []
            i += 1
            continue
        if state == "'":
            state = "" if c == "'" else state
            current.append("_" if c in "();<>|&" else c)
            i += 1
            continue
        if c == "\\":
            if i + 1 >= n:
                return None
            if text[i + 1] != "\n":
                following = text[i + 1]
                current.append("\\" + ("_" if following in "();<>|&" else following))
            i += 2
            continue
        if state == '"':
            state = "" if c == '"' else state
            current.append("_" if c in "();<>|&" else c)
            i += 1
            continue
        if c in "'\"":
            state = c
            current.append(c)
        elif c == "#" and (not current or current[-1] in " \t"):
            state = "#"
        elif c in ";|&()\n" and not whole:
            segments.append("".join(current))
            current = []
        else:
            current.append(c)
        i += 1
    # A comment that the line ends in hides nothing from whoever reads the line whole.
    if state and not (whole and state == "#"):
        return None
    return segments + ["".join(current)]


def last_segment(text: str) -> str | None:
    """The text after the last real separator (see real_segments)."""
    segments = real_segments(text)
    return None if segments is None else segments[-1]


def final_command(text: str) -> tuple[str, list[str], bool] | None:
    """The command in progress at the end of `text`, read the way the shell reads it:
    quotes included, separators (`;`, `&&`, `|`, `(`, newline) and prefixes
    (`sudo`, `env`, `FOO=1`, `timeout 60`) excluded. Name, arguments, and whether
    it has an output redirection.

    None if unknown: the end of `text` is inside a string, after an escape or in
    a comment; there is a backtick; the segment has no command. Whoever receives
    None must not conclude anything favourable.
    """
    segment = last_segment(text)
    if segment is None or "`" in segment:
        return None
    lexer = shlex.shlex(segment, punctuation_chars=True, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError:
        return None
    command: list[str] = []
    output = skip = False
    for token in tokens:
        if skip:
            skip = False
            continue
        if token and set(token) <= {"<", ">"}:
            output = output or ">" in token
            skip = True
            continue
        command.append(token)
    command = without_prefixes(command)
    if not command:
        return None
    return os.path.basename(command[0]), command[1:], output
# The target of a redirection is the token that follows it, not the command that
# contains it: `ls .claude/hooks 2>/dev/null` writes to /dev/null, not to the hooks.
REDIRECT = re.compile(r"(?:^|\s)\d*>>?\s*(?P<target>[^\s;&|<>()]+)")


def shell_segments(text: str) -> list[str]:
    return [s for s in re.split(r"[;&|\n]+|\$\(|\)", text) if s.strip()]


def redirect_targets(segment: str) -> list[str]:
    return [m.group("target") for m in REDIRECT.finditer(segment)]


# The redirections the segments do not show. Found on 2026-12-03, probing the hook:
# `echo x >| ~/.claude/hooks/y`, `>& file`, `x>file` and `1<> file` all wrote to a
# protected path unseen, while `> file` and `&> file` were blocked.
#   CUT_REDIRECT  `>|` (overwrite despite noclobber) and `>&` (stdout and stderr to a
#                 file): the cut at `|` and `&` leaves the operator in one segment and
#                 its target in the next. Read on the whole line, quotes included,
#                 like the segments are.
#   ANY_REDIRECT  every form, also glued to the word before it (`x>file`) and `<>`
#                 (opens for reading *and* writing). REDIRECT wants a space in front
#                 because inside quotes `->` and `=>` are arrows; this one is read
#                 only where the quoted punctuation is already gone (real_segments).
# A file descriptor (`2>&1`, `>&-`) comes out as a target too: it names no file
# anyone protects.
CUT_REDIRECT = re.compile(r">[|&]\s*(?P<target>[^\s;&|<>()]+)")
ANY_REDIRECT = re.compile(r"(?:<>|>>?)[|&]?\s*(?P<target>[^\s;&|<>()]+)")


def unsegmented_redirect_targets(text: str) -> list[str]:
    """The targets of the redirections of the whole line that `redirect_targets`
    cannot see segment by segment. They only add targets: none is taken away.

    A line that ends inside a string or an escape has no reading without its quoted
    punctuation: it is read as it is written, arrows included. Not reading it at all
    let `x>file` through again behind an unclosed quote (commit review of 2026-12-03)."""
    targets = [m.group("target") for m in CUT_REDIRECT.finditer(text)]
    whole = real_segments(text, whole=True)
    return targets + [m.group("target") for m in ANY_REDIRECT.finditer(whole[0] if whole else text)]


@functools.lru_cache(maxsize=8192)
def _shell_tokens(segment: str) -> tuple[str, ...]:
    cleaned = REDIRECT.sub(" ", segment)
    try:
        return tuple(shlex.split(cleaned))
    except ValueError:
        return tuple(cleaned.split())


def shell_tokens(segment: str) -> list[str]:
    """Tokens of the command, redirections removed. Unbalanced quotes: best effort.

    Remembered per segment: the checks on protected files, removals, links and secrets
    each tokenize the same segments, and shlex was most of the time of a command that
    names a large script (2026-12-15: up to 2 s for `php -l` on a controller, of the
    10 s the hook has)."""
    return list(_shell_tokens(segment))


def plugin_data(arg: str) -> bool:
    """`arg` is a clean path that really leads inside `~/.claude/plugins/data/`: no
    `..`, quotes or shell characters, and with links resolved it stays under there. An
    argument that merely *contains* that piece of path is not enough."""
    if arg.startswith("-") or any(c in arg for c in "'\"();`$|&<>*?[]{}\\\n") or ".." in arg.split("/"):
        return False
    try:
        base = (Path.home() / ".claude" / "plugins" / "data").resolve()
        real = Path(os.path.expanduser(arg)).resolve()
    except (OSError, RuntimeError):
        return False
    return real != base and is_inside(real, base)


OWN_FINGERPRINT_FLAGS = {"-I", "-B"}


def own_fingerprint(tokens: list[str]) -> bool:
    """`python3 -I <this plugin's extensions.py> fingerprint <folder>` and nothing else.

    It is the command `/guardrail:scan` tells the agent to run, and it only reads the
    folder: the code is the module this hook imports, so it is trusted as much as the
    hook is. False positive of 2026-12-02: the fingerprint of a plugin in
    `~/.claude/plugins/marketplaces/` was denied as a modification of the plugins,
    and the scan of a marketplace already on the machine could not be done as written.

    What the hook reads must be what the shell will run (commit reviews of 2026-12-03):
    - the script by its absolute path: a relative one names another file after a `cd`;
    - `python3` by its bare name, not a path to some other program;
    - with `-I`, so that a PYTHONPATH of the session, or a module in the working
      directory, cannot put other code in the place of the standard library;
    - and, which the caller checks, as the first command of the line the user sees:
      after a function, an alias or a PATH set earlier, `python3` is no longer Python.
    Everything else errs towards blocking: another script, a link that leads
    elsewhere, a second folder, a flag that makes Python run other code (`-`, `-i`,
    `-m`, `-c`, `-W x`), a prefix in front of the command (`env`, `X=y`).

    A last token `2>` is what the cut at `&` leaves of `2>&1`: it is not an operand.
    The targets of the redirections are read elsewhere, and stay targets.
    """
    if tokens and re.fullmatch(r"\d*>>?", tokens[-1]):
        tokens = tokens[:-1]
    if len(tokens) < 5 or tokens[0] not in ("python", "python3"):
        return False
    args = tokens[1:]
    flags = [a for a in args if a.startswith("-")]
    operands = [a for a in args if not a.startswith("-")]
    if "-I" not in flags or any(f not in OWN_FINGERPRINT_FLAGS for f in flags):
        return False
    if len(operands) != 3 or operands[1] != "fingerprint" or args[-3:] != operands:
        return False
    script = os.path.expanduser(operands[0])
    if not script.startswith("/") or any(c in script for c in "'\"();`$|&<>*?[]{}\\\n"):
        return False
    try:
        return Path(script).resolve() == Path(extensions.__file__).resolve()
    except (OSError, RuntimeError):
        return False


def write_targets(segment: str, leading: bool = False) -> list[str]:
    """The operands the command *writes* to. A read command has none.

    `leading`: the segment is the first command of the line the user sees, where
    nothing before it can have changed what its words mean (see own_fingerprint)."""
    targets = redirect_targets(segment)
    unprefixed = shell_tokens(segment)
    tokens = without_prefixes(unprefixed)
    if not tokens:
        return targets
    mode = WRITER_TARGETS.get(os.path.basename(tokens[0]))
    if mode is None:
        return targets
    if leading and mode == "opaque" and tokens == unprefixed and own_fingerprint(tokens):
        return targets
    args = tokens[1:]
    flags = [a for a in args if a.startswith("-")]
    operands = [a for a in args if not a.startswith("-")]
    if mode == "of":
        return targets + [a.split("=", 1)[1] for a in args if a.startswith("of=")]
    if mode == "inplace" and not any(IN_PLACE_FLAG.match(f) for f in flags):
        return targets
    if mode == "last" and not any(f in ("-t", "--target-directory") for f in flags):
        operands = operands[-1:]
    if mode == "opaque":
        # A script that receives the path of a plugin log reads it: `.claude/plugins/data/`
        # is the plugins' data (logs, state), not their code. False positive of
        # 2026-10-07: `node join.ts ~/.claude/plugins/data/…/log.jsonl` denied as a
        # modification of the plugins. Whoever really writes there (tee, cp, rm, sed -i, `>`) is still seen.
        if not any(f in INLINE_CODE_FLAGS or re.fullmatch(r"-[a-zA-Z]*[ce]", f) for f in flags):
            # The first operand is the script the interpreter runs: it reads it, it does
            # not write it. False positive of 2026-11-26: `python3 -I
            # ~/.claude/plugins/cache/…/scripts/controlla.py note.md` denied as a
            # modification of the plugin. The script's arguments stay targets. If a flag
            # with a value comes first (`-W ignore`), the value is exempted instead of the
            # script, which stays a target: the error goes towards blocking. With `-` the
            # script comes from stdin (`python3 - guard.py < patch.py`) and the first
            # operand is already an argument: nothing is exempted.
            script_from_stdin = "-" in flags
            operands = [a for a in (operands if script_from_stdin else operands[1:]) if not plugin_data(a)]
    return targets + operands


def secret_names(values: list[str]) -> list[str]:
    """The secret file names among `values`, templates excluded (.env.example)."""
    return [
        m.group(0)
        for value in values
        for m in SECRET_FILE.finditer(value)
        if not SECRET_TEMPLATE.search(m.group(0))
    ]


def file_operands(segment: str) -> list[str]:
    """The operands the command treats as files, without the grep/sed/awk pattern."""
    tokens = without_prefixes(shell_tokens(segment))
    if not tokens:
        return []
    args = tokens[1:]
    if os.path.basename(tokens[0]) not in PATTERN_COMMANDS:
        return [a for a in args if not a.startswith("-")]
    operands: list[str] = []
    pattern_from_flag = skip = False
    for arg in args:
        if skip:
            skip = False
            continue
        if not arg.startswith("-"):
            operands.append(arg)
        elif arg.split("=", 1)[0] in PATTERN_FLAGS or PATTERN_SHORT_FLAG.fullmatch(arg):
            pattern_from_flag = True
            # The value of -e is the pattern (`sed -e "s/x/os.environ['A']/"`): it is not
            # a file. The value of -f is, and it gets read.
            skip = "=" not in arg and (arg in ("--regexp", "--expression") or (arg[1] != "-" and arg.endswith("e")))
    return operands if pattern_from_flag else operands[1:]


def check_secret_reads(text: str) -> None:
    """Blocks `cat .env` and the like: permissions.deny covers the Read tool, not the shell.

    The script of a sed is kept whole first: cut at its parentheses,
    `sed -i 's/mint(a, HEALERS.key, 0.0)/mint(a, HEALERS.key)/' tests/test_baths.py`
    left `HEALERS.key` among the operands, and the edit of a test was denied as the
    read of a private key (2026-11-24 and 2026-11-28)."""
    text = quiet_quoted_arguments(text, SCRIPT_COMMANDS)
    for segment in shell_segments(text):
        found = secret_names(file_operands(segment))
        written = secret_names(redirect_targets(segment))
        if not found and not written:
            continue
        if found and SECRET_READERS.search(segment):
            deny(
                f"read of a secret file from the shell ({found[0]}): the content would end up "
                "in the transcript, which stays on disk. For a variable's name read "
                ".env.example; for its value, ask the user. (guardrail: filesystem-shell-secrets.md)"
            )
        if found and SECRET_SOURCERS.search(segment):
            ask(
                f"source of a secret file ({found[0]}): loads credentials into the command's "
                "environment. Confirm it is intended?"
            )
        # cp/mv/ln are still caught in *both* directions: `cp .env x && cat x`
        # recycles the name. Redirections are not: they count only if they write to the secret.
        if written or (found and SHELL_WRITER_CMDS.search(segment)):
            name = (written + found)[0]
            ask(f"shell write to a secret file ({name}). Confirm it is intended and that the file is gitignored.")
    # After the segments, so that a read (a block) comes before a write (a confirmation).
    if (written := secret_names(unsegmented_redirect_targets(text))):
        ask(f"shell write to a secret file ({written[0]}). Confirm it is intended and that the file is gitignored.")


def removed_paths(segment: str) -> list[str]:
    """The files the command takes away from their place: rm and unlink, the source of mv, git rm/mv."""
    tokens = without_prefixes(shell_tokens(segment))
    if not tokens:
        return []
    command, args = os.path.basename(tokens[0]), tokens[1:]
    if command == "git":
        while args and args[0].startswith("-"):
            args = args[2:] if args[0] in ("-C", "-c") else args[1:]
        if not args:
            return []
        command, args = args[0], args[1:]
    operands = [a for a in args if not a.startswith("-")]
    if command in ("rm", "unlink", "shred"):
        return operands
    if command == "mv":
        return operands if any(a in ("-t", "--target-directory") for a in args) else operands[:-1]
    return []


TURNS_GUARDRAIL_OFF = "is the file that turns guardrail on in its project"


def guardrail_name(name: str) -> bool:
    """`name` denotes .guardrail.json, also as a glob (`.guardrail*`, `.[!.]*`) or with
    different case. As in bash, a glob that does not start with the dot does not
    take hidden files: `rm *.json` does not touch it."""
    name = name.lower()
    return name.startswith(".") and fnmatch.fnmatchcase(".guardrail.json", name)


def as_path(raw: str, cwd: str) -> Path:
    path = Path(os.path.expanduser(raw.strip("\"'")))
    return path if path.is_absolute() else Path(cwd or os.getcwd()) / path


def contains_guardrail(base: Path, depth: int = 2) -> bool:
    """Is `base` a directory with a .guardrail.json, up to `depth` levels below?"""
    try:
        if base.is_symlink() or not base.is_dir():
            return False
        if os.path.lexists(base / ".guardrail.json"):
            return True
        if depth == 0:
            return False
        with os.scandir(base) as entries:
            for index, entry in enumerate(entries):
                if index > 500:
                    break
                if entry.name in ("node_modules", "vendor", ".git", ".venv", "venv"):
                    continue
                if entry.is_dir(follow_symlinks=False) and contains_guardrail(Path(entry.path), depth - 1):
                    return True
    except OSError:
        return False
    return False


def empty_operand(raw: str) -> bool:
    """An operand that, quotes and backslashes removed, names nothing.

    It is the remainder of a badly split line: in `rm -f "${D}/v*" "$(f)/x"` (nvm.sh)
    splitting on `$(` leaves an orphan `"`, which as a path is the working directory.
    So `source ~/.nvm/nvm.sh` was denied as if it deleted the project.
    """
    return not raw.strip("\"'\\ \t")


def temp_roots() -> list[Path]:
    """The system's and the session's temporary folders. Never `/`: with TMPDIR=/
    everything would be a copy. The home is excluded by `temp_copy`."""
    candidates = [Path("/tmp"), Path("/var/tmp"), Path(tempfile.gettempdir())]
    candidates += [Path(os.environ[k]) for k in ("TMPDIR", "TMP", "TEMP") if os.environ.get(k)]
    roots: list[Path] = []
    for candidate in candidates:
        try:
            real = candidate.resolve()
        except (OSError, RuntimeError):
            continue
        if real != Path(real.anchor) and real not in roots:
            roots.append(real)
    return roots


def temp_copy(folder: Path, cwd: str) -> bool:
    """Is `folder` a copy in a temporary folder that this session does not use?

    A copy of the project in /tmp (`git checkout-index`, `git archive`, `cp -r`)
    carries its .guardrail.json and its .claude/ along, which however turn on and
    configure nothing: removing or rewriting them does not turn guardrail off. It
    would only if the working directory or the session's project were inside it,
    and there the check stays. The home is never a copy, even if it sits under /tmp
    (the tests create a fake one). False positive of 2026-10-04:
    `rm -rf /tmp/claude-1000/tmp.X` denied for the copy it contained.
    """
    try:
        real = folder.resolve()
        home = Path.home().resolve()
    except (OSError, RuntimeError):
        return False
    if is_inside(real, home):
        return False
    if not any(real != root and is_inside(real, root) for root in temp_roots()):
        return False
    session = [cwd or os.getcwd(), os.environ.get("CLAUDE_PROJECT_DIR", "")]
    return not any(where and is_inside(Path(where), real) for where in session)


def governed_folder(path: Path) -> Path:
    """The folder a configuration file acts on: the one containing the
    .guardrail.json, or the project containing the .claude/ (the innermost counts)."""
    parts = path.parts
    if ".claude" in parts[:-1]:
        return Path(*parts[: len(parts) - 1 - parts[::-1].index(".claude")])
    return path.parent


def link_to_guardrail(segment: str) -> bool:
    """`ln` or `cp -l/-s` with .guardrail.json among the operands: a second name for the file."""
    tokens = without_prefixes(shell_tokens(segment))
    if not tokens:
        return False
    command, args = os.path.basename(tokens[0]), tokens[1:]
    links = command == "ln" or (
        command == "cp" and any(a in ("-l", "-s", "--link", "--symbolic-link") or re.match(r"^-[a-zA-Z]*[ls]", a) for a in args)
    )
    return links and any(guardrail_name(Path(a).name) for a in args if not a.startswith("-"))


def protected_change(match: re.Match) -> None:
    path = match.group("path")
    if match.group("plugin"):
        deny(
            f"shell modification of {path}: it is the code of the Claude Code hooks and plugins, "
            "that is of guardrail itself. It is updated with /plugin, never by hand by the agent. (guardrail: RULES-CORE.md 8)"
        )
    ask(
        f"shell modification of {path}: changes the rules that bind the agent or the user's "
        "settings. The user decides. (guardrail: RULES-CORE.md 8)"
    )


def judge_inline_code(text: str) -> str:
    """The code of `node -e` and `python3 -c` is judged whole, and then removed.

    shell_segments does not look at quotes: the parentheses and the `;` of the code
    would split the line in half, and a path read inside `require(…)` would look like
    an operand of node, that is a target. It is the false positive of 2026-10-04 on
    `.claude/plugins/known_marketplaces.json`. If the code writes or launches
    processes, the protected paths it names are targets; if not, it has none.

    It stays in the line only between double quotes with `$(` or a backtick inside:
    the shell runs those, before passing the text to the interpreter. And it stays if
    node or python are not really the command, read with the quotes: in
    `tee "; python3 -c '" .guardrail.json "'"` the command is tee, and it writes to
    .guardrail.json.
    """

    def judge(m: re.Match) -> str:
        code = m.group("code")
        if code.startswith('"') and ("$(" in code or "`" in code):
            return m.group(0)
        if inline_interpreter(m) is None:
            return m.group(0)
        if CODE_WRITES.search(code) or SPAWNS_PROCESS.search(code):
            for match in PROTECTED_PATH.finditer(code):
                protected_change(match)
        return m.group(0)[: m.start("code") - m.start()] + "''"

    return INLINE_CODE.sub(judge, text)


def inline_interpreter(m: re.Match) -> str | None:
    """The interpreter that runs the code of `m`, an INLINE_CODE match, read with the
    quotes: `node` or `python…`. None if the command is another one (`tee "; python3
    -c '" …`) or if the string is not the whole argument of the flag."""
    command = final_command(m.string[: m.start("code")])
    if (
        command is None
        or not re.fullmatch(r"node|python[\d.]*", command[0])
        or not command[1]
        or not CODE_FLAG.fullmatch(command[1][-1])
        or m.string[m.end():m.end() + 1] not in ("", " ", "\t", "\n", ";", "&", "|", ")")
    ):
        return None
    return command[0]


def judge_write_target(target: str, cwd: str) -> None:
    """Blocks or asks if `target`, which a command writes to, is a protected path."""
    if empty_operand(target):
        return
    # Also where it leads: `note.json` can be a link to .guardrail.json.
    try:
        real = as_path(target, cwd).resolve()
    except (OSError, RuntimeError, ValueError):
        real = None
    match = PROTECTED_PATH.search(target)
    if not match and cwd and real is not None:
        match = PROTECTED_PATH.search(str(real))
    if not match:
        return
    # The name and where it leads, both: a link in /tmp can lead to the project,
    # and a project's .guardrail.json can be a link towards /tmp.
    if real is not None and all(
        temp_copy(governed_folder(p), cwd) for p in (as_path(target, cwd), real)
    ):
        return
    protected_change(match)


def check_protected_writes(text: str, cwd: str = "", top: bool = False) -> None:
    """See _protected_writes. The same text is asked about twice, by the rules that hold in
    every folder and by those of an active project: on a large script it was most of the
    time of the hook (2026-12-22)."""
    if (found := _protected_writes_verdict(text, cwd, top)) is not None:
        raise Decision(found.verdict, found.reason)


@functools.lru_cache(maxsize=64)
def _protected_writes_verdict(text: str, cwd: str, top: bool) -> Decision | None:
    try:
        _protected_writes(text, cwd, top)
    except Decision as found:
        return found
    return None


def _protected_writes(text: str, cwd: str, top: bool) -> None:
    """Writes and removals of the files that govern guardrail and Claude Code.

    The segments are two series. First those of shell_segments, which cuts at every `;`,
    `|` or `)` even between quotes. Then those the shell sees (real_segments): in
    `tee "; x" .guardrail.json` the blind cut leaves `x" .guardrail.json`, without a
    command, and tee's write disappears. An extra series can only add
    confirmations and blocks, never remove them.

    `top`: `text` is the command line itself, not the payload of a `bash -c` or a
    launched script. Only there the first command of each series is `leading`.
    """
    verdicts = Verdicts()
    text = judge_inline_code(text)
    blind = shell_segments(text)
    real = real_segments(text) or []
    first_real = next((i for i, s in enumerate(real) if s.strip()), -1)
    series = [(s, top and i == 0) for i, s in enumerate(blind)]
    series += [(s, top and i == first_real) for i, s in enumerate(real)]
    for segment, leading in series:
        removed = None
        for raw in removed_paths(segment):
            if empty_operand(raw):
                continue
            if guardrail_name(Path(raw).name):
                if not temp_copy(as_path(raw, cwd).parent, cwd):
                    removed = raw
            elif not any(c in raw for c in "*?[") and contains_guardrail(as_path(raw, cwd)):
                if not temp_copy(as_path(raw, cwd), cwd):
                    removed = f"{raw}, which contains a .guardrail.json"
            if removed:
                break
        if removed is None and "guardrail" in segment.lower() and FIND_DELETE.search(segment):
            removed = "a .guardrail.json (find … -delete)"
        if removed:
            deny(
                f"removal of {removed}: {TURNS_GUARDRAIL_OFF}, removing it turns it off. Turning it off is "
                "the user's decision, and they do it themselves. If a rule blocks you wrongly, explain it "
                "to the user. (guardrail: RULES-CORE.md 8)"
            )
        if link_to_guardrail(segment):
            deny(
                "a link to .guardrail.json would give it a second name, from which to rewrite it without going "
                "through the confirmation. If a copy is needed, use cp without -l/-s. (guardrail: RULES-CORE.md 8)"
            )
        for target in write_targets(segment, leading):
            verdicts.run(judge_write_target, target, cwd)
    for target in unsegmented_redirect_targets(text):
        verdicts.run(judge_write_target, target, cwd)
    verdicts.settle()


# ---------------------------------------------------------------------------
# Bash: heredocs and invoked scripts
# ---------------------------------------------------------------------------

# A heredoc that writes to a file (cat > x <<EOF, tee x <<EOF) contains data, not
# commands: quoting `git push --force` in a README is not running it. A heredoc that
# feeds an interpreter (bash <<EOF, python - <<PY) remains commands and is left alone.
# Head of a heredoc that *archives* the body instead of running it. Two forms:
#   redirection or tee     `cat > docs/git.md <<EOF`
#   git/gh reading -       `git commit -F - <<EOF`, `gh issue create --body-file - <<EOF`
# git and gh with `-F -` take stdin as text to archive, never to run:
# a commit message that *describes* a blocked command does not run it, and it is the
# normal form in which this repo documents its own blocks. `bash <<EOF` stays
# out, and its body keeps being analysed. The head line and everything that
# follows the closing tag remain analysed anyway, in every case.
#
# *Who* receives the heredoc is decided the way the shell decides it: the line up to `<<`
# is read with its quotes (shlex), and what counts is the first command of the segment
# containing `<<`, prefixes removed. A regex on the line is not enough: in
# `bash -s "; python3 x" <<'EOF'` the `;` sits inside a string, and the body is
# run by bash. If the line cannot be read (unpaired quotes, `<<` inside a
# string, `<<<`), the body remains analysed. A `(` or a backtick before `<<`
# opens another command (`tee >(bash) <<EOF`, `python3 $(bash <<EOF …)`): there the
# receiver is unknown, and the body remains analysed.
#
# A data heredoc is such only if nobody re-runs what it writes: `cat > x <<EOF
# | bash` and `tee x <<EOF | bash` pass the body to a shell. And with the tag unquoted,
# `$(…)` and the backticks in the body are run by the shell, before anything else.
HEREDOC = re.compile(
    r"(?P<head>^(?P<before>[^\n]*?)(?<!<)<<(?!<)-?\s*(?P<q>['\"]?)(?P<tag>\w+)(?P=q)(?P<after>[^\n]*)\n)"
    r"(?P<body>.*?)(?P<end>^\s*(?P=tag)\s*$)",
    re.M | re.S,
)
GIT_STDIN_FLAGS = ("-F", "--file", "--body-file", "--notes-file")


def rewrite_heredoc(text: str, should_cut) -> str:
    """Removes the body of the heredocs for which `should_cut(m, receiver)` is true.

    The receiver is read from the *whole* command up to `<<`, not from the line alone:
    a line that looks like `python3 - <<EOF` can sit inside a string opened higher
    up (`X='` newline), and then it is not a heredoc and the text that follows is run
    by the shell. The bodies of the heredocs already met do not count for the quotes:
    the shell does not interpret them, and an apostrophe inside a text opens nothing.
    If the receiver is unknown, the body stays.
    """
    pieces: list[str] = []
    structure: list[str] = []
    pos = 0
    for m in HEREDOC.finditer(text):
        outside = text[pos:m.start()]
        pieces.append(outside)
        structure.append(outside)
        receiver = final_command("".join(structure) + m.group("before"))
        cut = receiver is not None and should_cut(m, receiver)
        # With the tag unquoted the shell runs the `$(…)` and the backticks of the body
        # before handing it to anyone: body removed, the substitutions remain.
        residue = "" if m.group("q") else "".join(f"$({s})\n" for s in shell_substitutions(m.group("body")))
        pieces.append(m.group("head") + residue + m.group("end") if cut else m.group(0))
        structure.append(m.group("head") + m.group("end") if receiver is not None else m.group(0))
        pos = m.end()
    pieces.append(text[pos:])
    return "".join(pieces)


def expands_substitutions(m: re.Match) -> bool:
    """Unquoted tag and a `$` or a backtick in the body: the shell expands the body
    before passing it to anyone, and the forms of expansion are more than `$(…)`. The
    body is then not removed, it remains analysed in full. The substitutions that
    rewrite_heredoc extracts are an extra check, not this one: if the extraction
    missed one, the whole body shows it anyway."""
    body = m.group("body")
    return not m.group("q") and ("$" in body or "`" in body)


def data_heredoc(m: re.Match, receiver: tuple[str, list[str], bool]) -> bool:
    """`cat > x <<EOF`, `tee x <<EOF`, `git commit -F - <<EOF`: the body is archived."""
    # `tee x <<'EOF' >(bash)`: tee also writes into the process substitution.
    if "|" in m.group("after") or ">(" in m.group("after"):
        return False
    if expands_substitutions(m):
        return False
    name, args, output = receiver
    if name == "cat":
        return output
    if name == "tee":
        return True
    if name in ("git", "gh"):
        return any(
            (a in GIT_STDIN_FLAGS and i + 1 < len(args) and args[i + 1] == "-") or a in {f"{f}=-" for f in GIT_STDIN_FLAGS}
            for i, a in enumerate(args)
        )
    return False

# Heredoc feeding a NON-shell interpreter: `python3 - <<PY`, `node <<JS`.
# The body is commands — for that interpreter, not for the shell.
#
# The built-in rules see it only if that code can reach the shell: if it
# launches processes (`os.system("rm -rf ...")`, `subprocess`, `child_process`), if
# the interpreter is Ruby, Perl or PHP (there `system "…"` and backticks run without
# parentheses), or if the tag is unquoted and the body contains `$(` or a
# backtick, which the shell runs *before* passing the text to the interpreter.
# Otherwise a text quoted in a Python literal is not a command: a script
# that fixes a README with `find . -delete` or `base64 -d x | sh` inside was
# stopped as if it ran them. False positive of 2026-10-03/04.
#
# The PROJECT regexes instead always cut the body.
# They are arbitrary strings (a path, a flag) written to intercept a shell
# command: met inside a Python literal they describe, they do not run.
# On 2026-09-18 `ask_commands: ["scripts/clone-prod-to-dev\\.sh"]` triggered the
# confirmation on a script that merely printed that path, and its twin in
# `deny_commands` blocked the script that was diagnosing the guard — the same
# false positive of 2026-09-17, moved from the built-in rules to the project ones.
#
# `bash`/`sh`/`zsh` stay out: there the body is shell for real, and the project
# regexes must see it.
INTERPRETERS = re.compile(r"python[\d.]*|node|ruby|perl|php|Rscript")
INTERPRETERS_WITHOUT_SHELL = re.compile(r"python[\d.]*|node|Rscript")


SCRIPT_BY_INTERPRETER = re.compile(
    r"(?:^|[;&|(\n]\s*)(?:sudo\s+)?(?P<interp>(?:ba|z|da|k)?sh|python3?|node|php|perl|ruby)[ \t]+"
    r"(?P<flags>(?:-[\w=-]+[ \t]+)*)(?P<path>[^\s;&|()-][^\s;&|()]*)"
)
SCRIPT_DIRECT = re.compile(r"(?:^|[;&|(\n]\s*)(?:sudo\s+)?(?P<path>(?:\./|\.\./|~/)[^\s;&|()]+)")
SCRIPT_SOURCED = re.compile(r"(?:^|[;&|(\n]\s*)(?:source|\.)\s+(?P<path>[^\s;&|()]+)")


def strip_data_heredocs(text: str) -> str:
    return rewrite_heredoc(text, data_heredoc)


# `git commit -m "…"`, `git tag -m`, `git merge -m`: the quoted message is prose.
# On 2026-10-12 a commit that explained why `deploy-ftp.py --plain-ftp` is
# forbidden was itself denied by the project rule that names it.
# `git commit -m "…"`: the quoted message is prose for the project regexes, when
# the shell leaves it alone (single quotes, or double quotes without `$` and
# backticks). The words come from a scanner that tracks the quote state like the
# shell does: a regex blind to it took `--trailer "x -m 'y" ; evil.sh ; echo "z'"`
# for one single-quoted message and hid the `evil.sh` the shell runs
# (security review, 2026-11-08). Unbalanced quotes: nothing is stripped.
GIT_MESSAGE_COMMANDS = frozenset({"commit", "tag", "merge", "stash", "notes"})
GIT_VALUE_OPTIONS = frozenset({"-c", "-C", "--git-dir", "--work-tree", "--namespace"})


# What the scanner does not model, and the shell parses differently: ANSI-C and
# locale strings (`$'a\\'b'` keeps going past the escaped quote), command
# substitutions (their own quote context), comments (`#'` can rebalance quotes).
# With any of them in the text nothing is stripped (security review, 2026-11-08).
# Process substitutions too (`<(…)`, `>(…)`): the words after their `)` belong to the
# command before them, and the scanner would start a command there (security review
# of the commit, 2026-12-15: `watch <(true) grep 'a; rm -rf x' f`).
# Blanks are allowed between the two characters of each construct: a line
# continuation there is a space by the time the text gets here, and bash deletes it
# (`watch <\\⏎(true) grep …` is `watch <(true) grep …`).
UNMODELED_QUOTING = re.compile(r"\$[ \t]*['\"(]|`|(?:^|[\s;&|()])#|<[ \t]*<|[<>][ \t]*\(")


def quoted_words(text: str) -> list[list[list[tuple[str, int, int, bool]]]] | None:
    """Segments of words of parts. A part is (kind, start, end, active): kind is
    "bare", "single" or "double"; `start:end` is its raw span, quotes included;
    `active` says a double-quoted part carries `$` or a backtick. None if a
    quote never closes or the text has a construct the scanner does not model."""
    if UNMODELED_QUOTING.search(text):
        return None
    segments: list[list[list[tuple[str, int, int, bool]]]] = [[]]
    word: list[tuple[str, int, int, bool]] = []
    i, n = 0, len(text)

    def end_word() -> None:
        nonlocal word
        if word:
            segments[-1].append(word)
            word = []

    while i < n:
        c = text[i]
        if c in " \t":
            end_word()
            i += 1
        elif c in ";&|\n()":
            end_word()
            if segments[-1]:
                segments.append([])
            i += 1
        elif c == "'":
            close = text.find("'", i + 1)
            if close < 0:
                return None
            word.append(("single", i, close + 1, False))
            i = close + 1
        elif c == '"':
            j, active = i + 1, False
            while j < n and text[j] != '"':
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] in "$`":
                    active = True
                j += 1
            if j >= n:
                return None
            word.append(("double", i, j + 1, active))
            i = j + 1
        else:
            j = i
            while j < n and text[j] not in " \t;&|\n()'\"":
                j += 2 if text[j] == "\\" else 1
            j = min(j, n)
            word.append(("bare", i, j, False))
            i = j
    end_word()
    return segments


def inert_message(parts: list[tuple[str, int, int, bool]]) -> bool:
    return bool(parts) and all(kind != "bare" and not active for kind, _, _, active in parts)


def strip_commit_messages(text: str) -> str:
    """The quoted argument of `-m`/`--message` of git commit, tag, merge, stash and
    notes replaced by MESSAGE: a message is not a command."""
    segments = quoted_words(text)
    if segments is None:
        return text
    spans: list[tuple[int, int]] = []
    for words in segments:
        texts = ["".join(text[a:b] for _, a, b, _ in w) for w in words]
        k = 0
        while k < len(texts) and re.fullmatch(r"[A-Za-z_]\w*=.*", texts[k]):
            k += 1
        if k >= len(texts) or texts[k] != "git":
            continue
        k += 1
        while k < len(texts) and texts[k].startswith("-"):
            k += 2 if texts[k] in GIT_VALUE_OPTIONS else 1
        if k >= len(texts) or texts[k] not in GIT_MESSAGE_COMMANDS:
            continue
        for idx in range(k + 1, len(words)):
            parts, raw = words[idx], texts[idx]
            if raw in ("-m", "--message") and idx + 1 < len(words) and inert_message(words[idx + 1]):
                spans.append((words[idx + 1][0][1], words[idx + 1][-1][2]))
            elif parts[0][0] == "bare" and text[parts[0][1]:parts[0][2]] in ("--message=", "-m") and inert_message(parts[1:]):
                spans.append((parts[1][1], parts[-1][2]))
    for a, b in sorted(spans, reverse=True):
        text = text[:a] + "MESSAGE" + text[b:]
    return text


# Commands for which a quoted argument is text and nothing else: grep runs
# nothing and opens no file its pattern names.
INERT_PATTERN_COMMANDS = frozenset({"grep", "egrep", "fgrep"})
# For the names of the files a command reads, the script of sed is text too: it
# is not a list of operands.
SCRIPT_COMMANDS = frozenset({"sed"})
LEADING_KEYWORDS = frozenset({"then", "do", "else", "elif", "if", "while", "until", "!", "{"})
QUOTED_PUNCTUATION = frozenset(";&|()<>\n")


# The options of grep that take a value, as a letter of a cluster or as a long name.
# The value of one that is missing here would be taken for the first operand, that is
# for the pattern: of these, only `-f` and `--exclude-from` name a file.
GREP_SHORT_VALUES = frozenset("efmABCdD")
GREP_LONG_VALUES = frozenset({
    "--regexp", "--file", "--max-count", "--after-context", "--before-context", "--context", "--devices",
    "--directories", "--include", "--exclude", "--exclude-from", "--exclude-dir", "--label", "--binary-files",
    "--group-separator",
})
# The long options without a value. grep takes any unambiguous beginning of a long
# name (`--fil x` is `--file x`): a name that is in neither list is not guessed at.
GREP_LONG_FLAGS = frozenset({
    "--extended-regexp", "--fixed-strings", "--basic-regexp", "--perl-regexp", "--ignore-case", "--no-ignore-case",
    "--invert-match", "--word-regexp", "--line-regexp", "--count", "--color", "--colour", "--files-without-match",
    "--files-with-matches", "--only-matching", "--quiet", "--silent", "--no-messages", "--byte-offset",
    "--with-filename", "--no-filename", "--line-number", "--initial-tab", "--null", "--null-data", "--text",
    "--binary", "--recursive", "--dereference-recursive", "--line-buffered", "--no-group-separator",
})
# A redirection among the words: `<`, `2>`, `>>`, alone or with its target attached.
REDIRECTION_WORD = re.compile(r"\d*(?:<>|>>|<|>)")


def grep_pattern_words(args: list[str]) -> set[int]:
    """Which of the raw words after `grep` hold a pattern: the values of `-e` and
    `--regexp`, or, when the pattern comes from neither `-e` nor `-f`, the first
    operand. Every other word is an option or a file.

    Where the reading is not sure, nothing is a pattern and nothing gets hidden
    (security review of the commit, 2026-12-15): a long option that is not a full
    known name (`--fil "secrets/x" f` is `--file`, and the next word a file), quotes
    inside an option (`--fi"le"`, `-"f"`). A redirection is not an operand, with its
    target attached (`<"secrets/x"`) or in the next word. A wholly quoted option
    (`"-e"`) is read as an operand: that error leaves more text in view, not less."""
    patterns: set[int] = set()
    operands: list[int] = []
    from_flag = False
    options = True
    index = 0
    while index < len(args):
        word = args[index]
        redirection = REDIRECTION_WORD.match(word)
        if redirection:
            if redirection.end() == len(word):
                index += 1
        elif options and word == "--":
            options = False
        elif options and word.startswith("-") and len(word) > 1 and ("'" in word.partition("=")[0] or '"' in word.partition("=")[0]):
            return set()
        elif options and word.startswith("--"):
            name, equals, _ = word.partition("=")
            if name not in GREP_LONG_VALUES and name not in GREP_LONG_FLAGS:
                return set()
            if name in ("--regexp", "--file"):
                from_flag = True
            if name == "--regexp":
                patterns.add(index if equals else index + 1)
            if not equals and name in GREP_LONG_VALUES:
                index += 1
        elif options and word.startswith("-") and len(word) > 1:
            for at, letter in enumerate(word[1:], start=1):
                if letter in GREP_SHORT_VALUES:
                    attached = at < len(word) - 1
                    if letter in "ef":
                        from_flag = True
                    if letter == "e":
                        patterns.add(index if attached else index + 1)
                    if not attached:
                        index += 1
                    break
        else:
            operands.append(index)
        index += 1
    if not from_flag and operands:
        patterns.add(operands[0])
    return patterns


PLAIN_FRONT_WORD = re.compile(r"[A-Za-z0-9_./:=+,@%-]+")


def expands(text: str, word: list[tuple[str, int, int, bool]]) -> bool:
    """An unquoted `{` or `$` in the word: the shell makes other words of it."""
    return any(kind == "bare" and any(c in "{$" for c in text[a:b]) for kind, a, b, _ in word)


def redirection_inside(text: str, word: list[tuple[str, int, int, bool]]) -> bool:
    """An unquoted `<` or `>` in the word, after the operator it may start with."""
    start = word[0][1]
    lead = REDIRECTION_WORD.match(text, start) if word[0][0] == "bare" else None
    after = lead.end() if lead else start
    return any(kind == "bare" and any(text[i] in "<>" for i in range(max(a, after), b)) for kind, a, b, _ in word)


def quiet_quoted_arguments(text: str, commands: frozenset[str] = INERT_PATTERN_COMMANDS, whole: bool = False) -> str:
    """`text` with the shell punctuation inside the quoted arguments of `commands`
    turned into `_`, so that the rules that cut the line at every `;`, `|` or `)`
    stop cutting through a pattern. With `whole`, every character, but only of
    the words that are a pattern of grep: see `project_rules_text`.

    In `grep -nE 'curl|sudo|rm -rf /' demo.sh` nothing runs but grep, and yet the
    `|` put `sudo` and `rm` in command position: a confirmation, and a block for
    `'…|find .*-delete'` (2026-11-21, while auditing a demo script); in
    `grep "a\\|cp .env" ci.yml` it was a write to a secret file, in
    `grep "x|python3 scripts/check" .claude/skills/…/SKILL.md` a change to a skill.

    Only where the scanner reads the whole line (see UNMODELED_QUOTING), only for
    a command written plainly in command position, and never inside double
    quotes that carry `$` or a backtick: the shell runs those. Same length as
    `text`: the positions do not move.
    """
    segments = quoted_words(text)
    if segments is None:
        return text
    chars = list(text)
    for words in segments:
        texts = ["".join(text[a:b] for _, a, b, _ in word) for word in words]
        # The scanner cuts at every `&` and `|`, also at the one that ends `>&`, `<&`
        # or `>|`: the piece that follows starts with the target of a redirection,
        # not with a command. `watch >&FOO=1 grep 'a; rm -rf x' f` gave a piece that
        # read `FOO=1 grep …` (security review of the commit, 2026-12-15).
        before = words[0][0][1] - 1 if words else -1
        while before >= 0 and text[before] in " \t":
            before -= 1
        # Blanks between the two characters too: a line continuation inside `>&` was
        # made a space before the text got here.
        operator = before - 1
        while operator >= 0 and text[operator] in " \t":
            operator -= 1
        if operator >= 0 and ((text[before] == "&" and text[operator] in "<>") or (text[before] == "|" and text[operator] == ">")):
            continue
        k = 0
        while k < len(texts) and texts[k] in LEADING_KEYWORDS:
            k += 1
        # Not plain: behind `watch`, or behind a line that `env -S` or `flock -c`
        # carried, the quoted words are a shell string or were split again. In
        # `env -S '-i watch' grep 'a; rm -rf x' f` the watch is inside the line
        # (security review of the commit, 2026-12-15).
        command, plain = real_command(texts[k:])
        if not command or command[0] not in commands or not plain or command != texts[len(texts) - len(command):]:
            continue
        # The words in front of the grep are read here as they are written, quotes
        # included, and by the shell without them: `env -"S" 'watch' grep …`,
        # `flock 2>x …`. Only plain words are trusted, and never a `watch` among them.
        front = texts[k:len(texts) - len(command)]
        if any(not PLAIN_FRONT_WORD.fullmatch(t) or os.path.basename(t) in SHELL_STRING_LAUNCHERS for t in front):
            continue
        arguments = words[len(texts) - len(command) + 1:]
        # What makes one word here two words to the shell, or other words: a
        # redirection glued inside it (`grep x<"secrets/f"`), a brace expansion
        # (`grep {'a',"secrets/f"}`), a variable that may hold an option (`$o`).
        # Nothing of such a grep is taken for a pattern.
        if whole and any(redirection_inside(text, word) or expands(text, word) for word in arguments):
            continue
        patterns = grep_pattern_words(command[1:]) if whole else None
        for at, word in enumerate(arguments):
            if patterns is not None and at not in patterns:
                continue
            for kind, a, b, active in word:
                if kind == "bare":
                    for i in range(a + 1, b):
                        if chars[i - 1] == "\\" and chars[i] in QUOTED_PUNCTUATION:
                            chars[i] = "_"
                elif not active:
                    for i in range(a + 1, b - 1):
                        if whole or chars[i] in QUOTED_PUNCTUATION:
                            chars[i] = "_"
    return "".join(chars)


# After any of these, `grep` may no longer be grep: a function or an alias with its
# name, another PATH, code brought in by source or eval.
REDEFINES_COMMANDS = re.compile(r"\b(?:alias|function|eval|source|hash|enable)\b|\(\s*\)|\bPATH\+?=|(?:^|[;&|\s])\.\s")


def project_rules_text(project_text: str) -> str:
    """The text `deny_commands` and `ask_commands` are matched against: without the
    quoted pattern of a grep in command position.

    A project rule describes a command, and nothing in the pattern of a grep runs.
    Yet `ps -eo args | grep -E "build-and-push|git (rebase|push)"` asked as a push,
    nine times while waiting for builds, and `grep -n -E "…|/promote|/deploy-prod|if:"
    promote-to-production.yml` was denied as a promotion (2026-12-04): 19 of the 166
    project-rule hits of two weeks on two machines were the text of a grep pattern.
    The rules cannot avoid it by themselves: one anchored at the command position
    still meets `\\|git worktree` in a pattern, one that is not meets everything.

    Only the pattern: the files a grep opens, the value of `-f`, of `--include` and
    of the other options stay in view, quoted or not, because a rule may forbid
    reading a file (`grep . "secrets/prod.yaml"` prints it; security review of the
    commit, 2026-12-15). Only for a grep written plainly, on a line the scanner
    reads whole and that does not redefine commands. `allow_commands` keeps reading
    the line as written: hiding text from it could only make it match more."""
    if REDEFINES_COMMANDS.search(project_text):
        return project_text
    return quiet_quoted_arguments(project_text, whole=True)


def strip_interpreter_heredocs(text: str) -> str:
    """The text the PROJECT REGEXES apply to, and only those.

    Removes the body of the heredocs directed to a non-shell interpreter. The head
    line stays: `python3 - <<PY` is still a command, and if the head contains the
    pattern looked for, the rule triggers as before.

    For the built-in rules there is `strip_inert_heredocs`, which cuts less.
    """
    return rewrite_heredoc(
        text,
        lambda m, receiver: INTERPRETERS.fullmatch(receiver[0]) is not None and not stdin_to_a_shell(m, receiver),
    )


def strip_inert_heredocs(text: str) -> str:
    """The text for the BUILT-IN rules: without the bodies of the heredocs that cannot
    reach the shell (see the comment on HEREDOC)."""

    def inert(m: re.Match, receiver: tuple[str, list[str], bool]) -> bool:
        return (
            INTERPRETERS_WITHOUT_SHELL.fullmatch(receiver[0]) is not None
            and not SPAWNS_PROCESS.search(m.group("body"))
            and not stdin_to_a_shell(m, receiver)
            and not expands_substitutions(m)
        )

    return rewrite_heredoc(text, inert)


# ---------------------------------------------------------------------------
# Command substitutions (backtick, `$(…)`) and code that launches processes
# ---------------------------------------------------------------------------


def shell_substitutions(body: str) -> list[str]:
    """The commands the shell runs *inside* the body of a heredoc with an unquoted
    tag: `$(…)` and `` `…` ``. `\\$` and `` \\` `` are escaped, the quotes in there
    do not count. A `$(` or a backtick that does not close takes the rest of the
    body: when in doubt it remains analysed."""
    found: list[str] = []
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c == "\\":
            i += 2
        elif body.startswith("$(", i):
            end, depth, quoted = n, 1, ""
            for j in range(i + 2, n):
                k = body[j]
                if quoted:
                    quoted = "" if k == quoted else quoted
                elif k in "'\"":
                    quoted = k
                elif k == "(":
                    depth += 1
                elif k == ")":
                    depth -= 1
                    if depth == 0:
                        end = j
                        break
            found.append(body[i + 2:end])
            i = end + 1
        elif c == "`":
            j = i + 1
            while j < n and body[j] != "`":
                j += 2 if body[j] == "\\" else 1
            found.append(re.sub(r"\\([`$\\])", r"\1", body[i + 1:j]))
            i = j + 1
        else:
            i += 1
    return found


def _backticks_outside(text: str, keep_quotes: bool) -> str:
    """`` `cmd` `` becomes `$(cmd)` outside single quotes and comments.
    A backtick that does not close stays as it is."""
    outside: list[str] = []
    i, n = 0, len(text)
    state = ""
    while i < n:
        c = text[i]
        if state == "'":
            state = "" if c == "'" else state
            outside.append(c)
        elif c == "\\" and i + 1 < n:
            outside.append(text[i:i + 2])
            i += 1
        elif c == "'" and keep_quotes and state == "":
            state = "'"
            outside.append(c)
        elif c == '"' and keep_quotes:
            state = "" if state == '"' else ('"' if state == "" else state)
            outside.append(c)
        elif c == "#" and state == "" and keep_quotes and (not outside or outside[-1] in " \t\n;&|("):
            end = text.find("\n", i)
            end = n if end < 0 else end
            outside.append(text[i:end])
            i = end - 1
        elif c == "`":
            j = i + 1
            while j < n and text[j] != "`":
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                outside.append(text[i:])
                break
            inside = re.sub(r"\\([`$\\])", r"\1", text[i + 1:j])
            outside.append("$(" + _backticks_outside(inside, keep_quotes) + ")")
            i = j
        else:
            outside.append(c)
        i += 1
    if state == "'" and keep_quotes:
        # A quote that does not close: nobody knows what is quoted, and everything is read.
        return _backticks_outside(text, False)
    return "".join(outside)


def _receives_data(m: re.Match) -> bool:
    """The command of the segment containing `<<` archives the body instead of running it:
    `cat`, `tee`, `git`/`gh` with `-F -`. Deliberately a closed list: whoever is not in it
    (a shell in an unforeseen form, a launcher, an unknown command) could run the body,
    and its backticks remain commands. A coarse read, which does not look at quotes: it
    only serves to decide whether the backticks of a quoted body are text."""
    before = m.string[: m.start("head")] + m.group("before")
    words = [p for p in re.split(r"\$\(|[`;|&({]", before)[-1].split() if not re.fullmatch(r"\w+=\S*", p)]
    if not words:
        return False
    name, args = words[0], words[1:]
    if name in ("cat", "tee"):
        return True
    if name in ("git", "gh"):
        return any(
            (a in GIT_STDIN_FLAGS and i + 1 < len(args) and args[i + 1] == "-") or a in {f"{f}=-" for f in GIT_STDIN_FLAGS}
            for i, a in enumerate(args)
        )
    return False


def backticks_to_substitutions(text: str) -> str:
    """A command inside `` `…` `` is run by the shell like inside `$(…)`, and the rules
    only know how to read `$(…)`: it is rewritten. The bodies of the heredocs still present
    (those nobody archived) are converted without looking at quotes: they are text of
    another language, and an apostrophe must not hide a command."""
    if "`" not in text:
        return text
    pieces: list[str] = []
    pos = 0
    for m in HEREDOC.finditer(text):
        pieces.append(_backticks_outside(text[pos:m.start("body")], True))
        # Quoted tag: the shell expands nothing. The backticks of the body are
        # text only if it is received by a command that archives (`cat`, also inside
        # `"$(cat <<'EOF' …)"`); for anyone else they remain commands.
        if m.group("q") and _receives_data(m):
            pieces.append(m.group("body"))
        else:
            pieces.append(_backticks_outside(m.group("body"), False))
        pos = m.end("body")
    pieces.append(_backticks_outside(text[pos:], True))
    return "".join(pieces)


# Stdin read by the code passed to `python3 -c` / `node -e`.
READS_STDIN = re.compile(
    r"\binput\s*\(|stdin|readFileSync\s*\(\s*0\b|/dev/stdin|\bopen\s*\(\s*0\b|readline|fileinput|\bfd\s*=\s*0\b"
)


# The code of `-c`/`-e` is not read from the arguments of `final_command`: there the
# quoted punctuation is masked. If there is a flag but the text is not found, the
# worst is assumed: it reads stdin and launches processes.
UNKNOWN_CODE = "input(stdin) system("


def _inline_code(m: re.Match, args: list[str]) -> str | None:
    """The code passed with `-c`/`-e` to the interpreter that receives the heredoc `m`; None
    if the interpreter reads a program from stdin (`python3 -`, `node`)."""
    if not any(CODE_FLAG.fullmatch(a) for a in args):
        return None
    before = m.string[: m.start("head")] + m.group("before")
    found = list(INLINE_CODE.finditer(before))
    if found and not before[found[-1].end():].strip():
        return found[-1].group("code")[1:-1]
    return UNKNOWN_CODE


def stdin_to_a_shell(m: re.Match, receiver: tuple[str, list[str], bool]) -> bool:
    """`python3 -c 'os.system(input())' <<EOF`: the code reads stdin and launches
    processes, so the heredoc body can be a shell command. It remains analysed by
    the shell rules, in full: no guessing which of the two it is."""
    name, args, _ = receiver
    if INTERPRETERS_WITHOUT_SHELL.fullmatch(name) is None:
        return False
    code = _inline_code(m, args)
    return code is not None and READS_STDIN.search(code) is not None and SPAWNS_PROCESS.search(code) is not None


# --- strings the code passes to a process launcher ---------------------------

_PY_ALWAYS_SHELL = r"system|popen|getoutput|getstatusoutput|create_subprocess_shell"
_PY_WITH_SHELL = r"run|call|check_call|check_output|Popen"
_JS_ALWAYS_SHELL = r"exec|execSync"
_JS_WITH_SHELL = r"spawn|spawnSync|execFile|execFileSync"
# Where a call keeps the program and its arguments when no shell is involved:
# (position of the program, position of the argument list or None, whether the
# arguments repeat the program as argv[0], whether they come one per position
# instead of as a list). `subprocess.run(["git", …])` has it all in the first
# argument; `os.execvp("git", ["git", …])` and `os.spawnv(mode, path, [argv0, …])`
# repeat the name; `os.execlp("git", "git", "push")` and
# `asyncio.create_subprocess_exec("git", "push")` spread the arguments; Node's
# `spawn("git", ["push"])` passes the arguments alone.
_ARGV = {
    False: {
        **{n: (0, None, False, False) for n in _PY_WITH_SHELL.split("|")},
        **{n: (0, 1, True, False) for n in ("execv", "execve", "execvp", "execvpe", "posix_spawn", "posix_spawnp")},
        **{n: (1, 2, True, False) for n in ("spawnv", "spawnve", "spawnvp", "spawnvpe")},
        **{n: (0, 1, True, True) for n in ("execl", "execle", "execlp", "execlpe")},
        **{n: (1, 2, True, True) for n in ("spawnl", "spawnle", "spawnlp", "spawnlpe")},
        "create_subprocess_exec": (0, 1, False, True),
    },
    True: {n: (0, 1, False, False) for n in _JS_WITH_SHELL.split("|")},
}
_PY_ARGV_ONLY = "|".join(n for n in _ARGV[False] if n not in _PY_WITH_SHELL.split("|"))
_CALLS = {
    False: re.compile(
        rf"(?P<n>{_PY_ALWAYS_SHELL}|{_PY_WITH_SHELL}|{_PY_ARGV_ONLY}|eval|exec)\s*\("
    ),
    True: re.compile(
        rf"(?P<n>{_JS_ALWAYS_SHELL}|{_JS_WITH_SHELL}|eval)\s*\("
    ),
}
_ALWAYS_SHELL = {
    False: frozenset(_PY_ALWAYS_SHELL.split("|")),
    True: frozenset(_JS_ALWAYS_SHELL.split("|")),
}
_WITH_SHELL = {
    False: frozenset(_PY_WITH_SHELL.split("|")),
    True: frozenset(_JS_WITH_SHELL.split("|")),
}
_SHELL_ON = re.compile(r"\bshell\s*[=:]\s*(?!False\b|false\b|0\b|None\b|null\b|undefined\b)")
_STRING_PREFIX = re.compile(r"[rRbBfFuU]{1,2}(?=['\"])")
_DYNAMIC = "$DYNAMIC"
# An element of an argument list that stands for any number of elements: `*rest`,
# `...rest`, or what follows the list (`["git", "push"] + extra`).
_SPLAT = object()


class _Unreadable(Exception):
    pass


def _string_end(src: str, i: int, js: bool) -> int:
    """Index right after the string that starts at `i` (where the quote is)."""
    q = src[i]
    triple = not js and src.startswith(q * 3, i)
    j = i + (3 if triple else 1)
    n = len(src)
    while j < n:
        c = src[j]
        if c == "\\":
            j += 2
        elif triple and src.startswith(q * 3, j):
            return j + 3
        elif not triple and c == q:
            return j + 1
        elif not triple and c == "\n" and not (js and q == "`"):
            raise _Unreadable
        else:
            j += 1
    raise _Unreadable


def _call_end(src: str, i: int, js: bool, comments: bool = False) -> int:
    """Index of the parenthesis that closes the call opened right before `i`. With
    `comments` the comments in between are skipped: in a call written over several
    lines, the apostrophe of `# don't` would open a string that never closes."""
    depth, n = 1, len(src)
    while i < n:
        c = src[i]
        if c in "'\"" or (js and c == "`"):
            i = _string_end(src, i, js)
            continue
        if comments and ((c == "#" and not js) or (js and src.startswith("//", i))):
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if comments and js and src.startswith("/*", i):
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise _Unreadable


def _decode(src: str, js: bool, prefix: str, raw_text: str) -> str:
    if js:
        return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t", "r": "\r"}.get(m.group(1), m.group(1)), raw_text)
    if "f" in prefix.lower():
        return re.sub(r"\{[^{}]*\}", _DYNAMIC, raw_text.replace("{{", "{").replace("}}", "}"))
    try:
        import ast

        value = ast.literal_eval(prefix + src)
        return value if isinstance(value, str) else raw_text
    except (ValueError, SyntaxError):
        return raw_text


def _first_argument(args: str, js: bool) -> str | None:
    """The first argument of a call as shell text, if it contains literals:
    `'rm -rf ' + d` becomes `rm -rf $DYNAMIC`, because what cannot be read is a
    variable, and a variable in a destructive command is forbidden. None if there is
    no literal at all (`os.system(cmd)`): there nothing is known."""
    parts: list[str] = []
    literal = False
    i, n = 0, len(args)
    try:
        while i < n:
            c = args[i]
            if c in " \t\r\n+":
                i += 1
                continue
            if c == ",":
                break
            m = None if js else _STRING_PREFIX.match(args, i)
            start = i + (m.end() - m.start() if m else 0)
            if args[start:start + 1] in ("'", '"') or (js and c == "`"):
                end = _string_end(args, start, js)
                triple = not js and args.startswith(args[start] * 3, start)
                length = 3 if triple else 1
                raw_text = args[start + length:end - length]
                text = _decode(args[start:end], js, m.group(0) if m else "", raw_text)
                # `"rm -rf %s" % d`, `"rm -rf {}".format(d)`: the placeholder is a variable.
                rest = args[end:].lstrip()
                if not js and (rest.startswith("%") or rest.startswith(".format")):
                    text = re.sub(r"%[sdr]|\{[^{}]*\}", _DYNAMIC, text)
                parts.append(text)
                literal = True
                i = end
                continue
            # An expression that is not a literal: skip up to the next `+` or `,`.
            depth = 0
            while i < n:
                k = args[i]
                if k in "'\"" or (js and k == "`"):
                    i = _string_end(args, i, js)
                    continue
                if k in "([{":
                    depth += 1
                elif k in ")]}":
                    depth -= 1
                elif depth <= 0 and k in ",+":
                    break
                i += 1
            parts.append(_DYNAMIC)
    except _Unreadable:
        return "".join(parts) if literal else None
    return "".join(parts) if literal else None


def _without_comments(src: str, js: bool) -> str:
    """`src` without its comments, strings untouched: a list written over several
    lines can have a comment between two of its elements."""
    out: list[str] = []
    i = start = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c in "'\"" or (js and c == "`"):
            i = _string_end(src, i, js)
            continue
        if (c == "#" and not js) or (js and src.startswith("//", i)):
            out.append(src[start:i])
            j = src.find("\n", i)
            i = start = n if j < 0 else j
            continue
        if js and src.startswith("/*", i):
            out.append(src[start:i] + " ")
            j = src.find("*/", i + 2)
            i = start = n if j < 0 else j + 2
            continue
        i += 1
    out.append(src[start:])
    return "".join(out)


def _split_top(src: str, js: bool, i: int = 0, closed: bool = False) -> tuple[list[str], int]:
    """`src` from `i` cut at the commas outside strings and brackets, the empty pieces
    dropped (a trailing comma), and the index where the cut ended. With `closed`,
    `src[i - 1]` opens a bracket and the cut ends at the one that closes it (an
    unclosed one raises _Unreadable); otherwise at the end of `src`."""
    parts: list[str] = []
    depth, start, n = 0, i, len(src)
    while i < n:
        c = src[i]
        if c in "'\"" or (js and c == "`"):
            i = _string_end(src, i, js)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if closed and depth < 0:
                break
        elif c == "," and depth == 0:
            parts.append(src[start:i])
            start = i + 1
        i += 1
    else:
        if closed:
            raise _Unreadable
    parts.append(src[start:i])
    return [p.strip() for p in parts if p.strip()], i


def _positional(args: str, js: bool, keyword: str | None = None) -> list[str] | None:
    """The positional arguments of a call; in Python the keyword ones (`check=True`,
    `**kw`) are left out. With `keyword`, a call without positional arguments that
    names it gets its value as the first one: `subprocess.run(cwd=d, args=[…])` is
    `subprocess.run([…], cwd=d)`. None if they cannot be read."""
    try:
        parts, _ = _split_top(args, js)
    except _Unreadable:
        return None
    if js:
        return parts
    # `subprocess.run(cmd := […])`: the value is what is passed.
    parts = [re.sub(r"^[A-Za-z_]\w*\s*:=\s*", "", p) for p in parts]
    positional = [p for p in parts if not re.match(r"(?:\*\*|[A-Za-z_]\w*\s*=(?!=))", p)]
    if keyword and not positional:
        for p in parts:
            m = re.match(rf"{keyword}\s*=(?!=)\s*", p)
            if m:
                return [p[m.end():]]
    return positional


def _list_items(arg: str, js: bool, names: "_Names | None" = None) -> list | None:
    """The elements of the argument list `arg`, each as _first_argument reads it: the
    text, with `$DYNAMIC` where it cannot be read, or None if it has no literal at all;
    `*rest`/`...rest` is _SPLAT, and so is whatever follows the list
    (`["git", "push"] + extra`). With `names`, `*base` of a name that holds one
    literal list is that list's elements (`[*base, "push"]`). Python's
    `shlex.split("…")` and `"…".split()` of a literal are lists too. None if `arg`
    is not a list. Raises _Unreadable."""
    if not js:
        split = None
        if arg.startswith(("shlex.split(", "split(")) and arg.endswith(")"):
            opening = arg.index("(") + 1
            if _call_end(arg, opening, js) == len(arg) - 1:
                split = _first_argument(arg[opening:-1], js), True
        elif arg.endswith(".split()"):
            split = _first_argument(arg[: -len(".split()")], js), False
        if split is not None:
            text, posix = split
            if text is None:
                return None
            try:
                return list(shlex.split(text) if posix else text.split())
            except ValueError:
                return text.split()
    if not arg or arg[0] not in ("[" if js else "[("):
        return None
    parts, close = _split_top(arg, js, 1, closed=True)
    tail = arg[close + 1:].strip()
    if arg[0] == "(" and len(parts) <= 1 and not arg[1:close].rstrip().endswith(","):
        # `(…)` without a comma is an expression in parentheses, not a tuple.
        return _list_items(parts[0], js, names) if parts and not tail else None
    splat = "..." if js else "*"
    items: list = []
    for p in parts:
        if not p.startswith(splat):
            items.append(_first_argument(p, js))
            continue
        spliced = names.lists_of(p[len(splat):]) if names is not None else None
        items += spliced[0] if spliced is not None and len(spliced) == 1 else [_SPLAT]
    return items + [_SPLAT] if tail else items


def _shell_word(item, js: bool) -> str:
    """An element of an argument list as one word of a shell line: what is literal
    quoted, what cannot be read an unquoted `$DYNAMIC`, as a variable would be."""
    if not isinstance(item, str):
        return _DYNAMIC
    if js:
        item = re.sub(r"\$\{[^{}]*\}", _DYNAMIC, item)
    if not item:
        return "''"
    return _DYNAMIC.join(shlex.quote(piece) if piece else "" for piece in item.split(_DYNAMIC))


def _shell_payload(rest: list) -> str | None:
    """`["bash", "-c", "…"]`: the string after the option with a `c`, which the shell
    runs as a command line. None if a script path or an option nobody can read comes
    first, and if the string has no literal at all: as with `shell=True`, a command
    built without literals is not judged (see _first_argument)."""
    skip = False
    for index, item in enumerate(rest):
        if skip:
            skip = False
            continue
        if not isinstance(item, str) or _DYNAMIC in item:
            return None
        if item in SHELL_OPTIONS_WITH_ARGUMENT:
            skip = True  # `-o pipefail`: the next element is not the script
            continue
        if item.startswith("-") and not item.startswith("--") and "c" in item[1:]:
            payload = rest[index + 1] if index + 1 < len(rest) else None
            return payload if isinstance(payload, str) else None
        if not item.startswith(("-", "+")):
            return None  # the path of a script
    return None


# --- what a name holds (second round of 2026-12-14) ---------------------------
#
# The review that brought in the argument lists found four common shapes that still
# went unseen: the list in a variable (`cmd = ["git", …]` and then
# `subprocess.run(cmd)`), `args=[…]` as a keyword, a launcher imported under another
# name (`from subprocess import run as r`), the options in front of `-c`/`-e` (see
# INLINE_CODE). What follows resolves the first three, from the text of the same code
# and only where it is literal.

# Ceiling on the readings of one call: a name assigned many times, a program and a
# list that both come from names. Beyond it the rest is not judged (each reading is
# a Bash check, about a millisecond: 64 of them keep the hook well inside its time).
_MAX_VARIANTS = 64
_IDENT = {
    False: r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*",
    True: r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*",
}
# Where the code gives a name a value or adds to it, read on the text with strings and
# comments blanked (_masked): an assignment (also annotated, `cmd: list[str] = […]`,
# or `:=`; in JavaScript with or without const/let/var), `+=`, the methods that add
# elements, a `for` over a literal. A keyword argument (`f(cmd=[…])`) looks like an
# assignment and counts as one: it can only add readings.
_SITES = {
    False: re.compile(
        rf"\bfor\s+(?P<loop>{_IDENT[False]})\s+in\b"
        rf"|(?<![\w.])(?P<name>{_IDENT[False]})\s*(?:"
        r"(?P<assign>(?::\s*(?:typing\.)?(?:list|tuple|List|Tuple|Sequence)\b[^=\n]*)?:?=(?!=))"
        r"|(?P<plus>\+=)|\.(?P<method>append|extend|insert)\s*\()"
    ),
    True: re.compile(
        rf"\bfor\s*\(\s*(?:const|let|var)\s+(?P<loop>{_IDENT[True]})\s+of\b"
        rf"|\b(?:const|let|var)\s+(?P<decl>{_IDENT[True]})(?:\s*:[^=;\n]*)?\s*=(?![=>])"
        rf"|(?<![\w$.])(?P<name>{_IDENT[True]})\s*(?:(?P<assign>=(?![=>]))|(?P<plus>\+=)"
        r"|\.(?P<method>push|unshift|splice)\s*\()"
    ),
}
# A name in the place of a list: `cmd`; `cmd[1:]`/`cmd.slice(1)`, the list without
# its first element; `cmd[0]`, the program (`os.execvp(cmd[0], cmd)`).
_REF = {
    False: re.compile(rf"(?P<name>{_IDENT[False]})\s*(?:(?P<tail>\[\s*1\s*:\s*\])|(?P<head>\[\s*0\s*\]))?"),
    True: re.compile(rf"(?P<name>{_IDENT[True]})\s*(?:(?P<tail>\.slice\(\s*1\s*\))|(?P<head>\[\s*0\s*\]))?"),
}
_STRUCTURE = re.compile(r"[()\[\]{}\n;,:\\]")
_CALL_NAME = re.compile(r"(?P<n>[A-Za-z_$][\w$]*)\s*\(")
_MASK_STOP = {False: re.compile(r"[\"'#]"), True: re.compile(r"[\"'`]|//|/\*")}
_LAUNCHERS = {
    False: frozenset(f"{_PY_ALWAYS_SHELL}|{_PY_WITH_SHELL}|{_PY_ARGV_ONLY}|eval|exec".split("|")),
    True: frozenset(f"{_JS_ALWAYS_SHELL}|{_JS_WITH_SHELL}|eval".split("|")),
}
# A launcher imported under another name: `from subprocess import run as r, Popen as P`
# (also in parentheses over several lines), `const { spawn: sp } = require(…)`,
# `import { execSync as sh } from …`. Read on the raw text: an alias found in a
# string or a comment only makes one more call recognized.
_RENAMING_IMPORT = {
    False: re.compile(r"\bfrom\s+[\w.]+\s+import\s+(?P<list>\([^)]*\)|[^\n;]*)"),
    True: re.compile(r"(?:(?:\b(?:const|let|var)|,)\s*\{(?P<list>[^{}]*)\}\s*=|\bimport\s*\{(?P<list2>[^{}]*)\}\s*from\b)"),
}
_RENAMED = {
    False: re.compile(r"([A-Za-z_]\w*)\s+as\s+([A-Za-z_]\w*)"),
    True: re.compile(r"([A-Za-z_$][\w$]*)(?:\s*:\s*|\s+as\s+)([A-Za-z_$][\w$]*)"),
}
# …or by assignment: `sh = os.system`, `git = subprocess.check_call`,
# `const sp = require('child_process').spawn`, `const run = util.promisify(cp.exec)`.
_RENAMING_ASSIGNMENT = {
    js: re.compile(
        r"(?<![\w$.])(?P<alias>[A-Za-z_$][\w$]*)\s*=\s*(?:(?:[\w$]+\.)*promisify\s*\(\s*)?"
        rf"(?:[\w$]+(?:\([^()\n]*\))?\.)*(?P<orig>{'|'.join(sorted(names))})(?![\w$])(?!\s*[(.])"
    )
    for js, names in _LAUNCHERS.items()
}


def _masked(src: str, js: bool) -> tuple[str, str]:
    """`src` twice, at the same length: with strings and comments blanked, where the
    structure of the code is read, and with only the comments blanked, where the
    values are. A string that does not close leaves the rest as it is."""
    code: list[str] = []
    plain: list[str] = []
    pos, n = 0, len(src)
    stop = _MASK_STOP[js]
    while True:
        m = stop.search(src, pos)
        if m is None:
            break
        j = m.start()
        if src[j] in "'\"`":
            try:
                k = _string_end(src, j, js)
            except _Unreadable:
                break
            code.append(src[pos:j] + "~" * (k - j))
            plain.append(src[pos:k])
        else:
            if src.startswith("/*", j):
                k = src.find("*/", j + 2)
                k = n if k < 0 else k + 2
            else:
                k = src.find("\n", j)
                k = n if k < 0 else k
            blank = src[pos:j] + re.sub(r"[^\n]", " ", src[j:k])
            code.append(blank)
            plain.append(blank)
        pos = k
    code.append(src[pos:])
    plain.append(src[pos:])
    return "".join(code), "".join(plain)


def _launcher_aliases(src: str, js: bool) -> dict[str, str]:
    """The other names under which the code `src` calls a launcher, each with the
    launcher's own name (see _RENAMING_IMPORT, _RENAMING_ASSIGNMENT)."""
    aliases: dict[str, str] = {}
    for m in _RENAMING_IMPORT[js].finditer(src):
        for item in _RENAMED[js].finditer(m.group("list") or m.groupdict().get("list2") or ""):
            if item.group(1) in _LAUNCHERS[js] and item.group(2) != item.group(1):
                aliases[item.group(2)] = item.group(1)
    for m in _RENAMING_ASSIGNMENT[js].finditer(src):
        if m.group("alias") != m.group("orig"):
            aliases[m.group("alias")] = m.group("orig")
    return aliases


class _Names:
    """What the names of the code `src` hold: the aliases of the launchers, and the
    literal lists bound to a name, read only when a launcher receives that name.

    The lists of a name are all those assigned to it anywhere in the code (also after
    the call, also in another function: who reads the text does not know which
    assignment runs, and judges them all), each followed by what the code adds to it
    (`cmd.append("--force")`, `cmd += […]`, `args.push('-f')`, `cmd = cmd + […]`),
    with a `$DYNAMIC` where what it adds cannot be read. A name with no literal list
    (`cmd = build()`, a parameter) gives nothing and is read as before; one that has
    both gets, beside its literal lists, the reading of before."""

    def __init__(self, src: str, js: bool):
        self.src, self.js = src, js
        self.aliases = _launcher_aliases(src, js)
        self.code = self.plain = ""
        self._sites: dict[str, list[tuple[str, int, str | None]]] | None = None
        self._lists: dict[str, list[list] | None] = {}

    def _scan(self) -> dict[str, list[tuple[str, int, str | None]]]:
        self.code, self.plain = _masked(self.src, self.js)
        sites: dict[str, list[tuple[str, int, str | None]]] = {}
        for m in _SITES[self.js].finditer(self.code):
            groups = m.groupdict()
            if groups.get("loop"):
                sites.setdefault(groups["loop"], []).append(("loop", m.end(), None))
                continue
            name = groups.get("decl") or groups["name"]
            kind = "plus" if groups.get("plus") else "method" if groups.get("method") else "assign"
            sites.setdefault(name, []).append((kind, m.end(), groups.get("method")))
        return sites

    def _end(self, pos: int, stops: str) -> int:
        """Where the expression that starts at `pos` ends: at a bracket that closes one
        opened before it, or at one of `stops` outside brackets."""
        depth = 0
        m = _STRUCTURE.search(self.code, pos)
        while m:
            c, i = m.group(), m.start()
            if c == "\\":
                m = _STRUCTURE.search(self.code, i + 2)  # a line continued
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth < 0:
                    return i
            elif depth == 0 and c in stops:
                return i
            m = _STRUCTURE.search(self.code, i + 1)
        return len(self.code)

    def _value(self, pos: int, stops: str) -> str:
        return self.plain[pos:self._end(pos, stops)].strip()

    def _items(self, text: str) -> list:
        """The elements of the list `text`, or one _SPLAT if it is not one."""
        try:
            items = _list_items(text, self.js, self)
        except _Unreadable:
            items = None
        return [_SPLAT] if items is None else items

    def _added(self, pos: int, method: str) -> list:
        """What `.append(…)`/`.push(…)` and the like, whose arguments start at `pos`, add."""
        parts = _positional(self.plain[pos:self._end(pos, "")], self.js)
        if parts is None:
            return [_SPLAT]
        if method == "extend":
            return self._items(parts[0]) if parts else []
        parts = parts[1:] if method == "insert" else parts[2:] if method == "splice" else parts
        return [_SPLAT if p.startswith(("*", "...")) else _first_argument(p, self.js) for p in parts]

    def _loop(self, pos: int) -> tuple[list[list], bool]:
        """The literal lists a `for` takes one by one (`for cmd in ([…], […]):`), and
        whether it also takes something else."""
        value = self._value(pos, "" if self.js else ":\n")
        if not value or value[0] not in "[(":
            return [], True
        try:
            parts, _ = _split_top(value, self.js, 1, closed=True)
            lists = [_list_items(part, self.js, self) for part in parts]
        except _Unreadable:
            return [], True
        found = [items for items in lists if items is not None]
        return found, len(found) < len(lists)

    def lists(self, name: str) -> list[list] | None:
        """The literal lists `name` holds; None if it has none."""
        if name in self._lists:
            return self._lists[name]
        self._lists[name] = None  # a name defined through itself
        if self._sites is None:
            self._sites = self._scan()
        if name not in self._sites and re.fullmatch(r"(?:self|cls|this)\.[^.]+", name):
            # `self.cmd` of a class attribute `cmd = […]`, `this.args` of a field.
            self._lists[name] = self.lists(name.split(".", 1)[1])
            return self._lists[name]
        bases: list[list] = []
        added: list = []
        opaque = False  # also assigned something that is no literal list
        for kind, pos, method in self._sites.get(name, ()):
            if kind == "loop":
                found, other_values = self._loop(pos)
                bases += found
                opaque = opaque or other_values
            elif kind == "method":
                added += self._added(pos, method or "")
            elif kind == "plus":
                added += self._items(self._value(pos, "\n;"))
            else:
                value = self._value(pos, "\n;,")
                other = re.match(rf"({_IDENT[self.js]})\s*\+\s*", value)
                if other and other.group(1) == name:
                    added += self._items(value[other.end():])  # `cmd = cmd + […]`
                    continue
                if other:
                    found = self.lists(other.group(1))
                    bases += [base + self._items(value[other.end():]) for base in found or ()]
                    opaque = opaque or found is None
                    continue
                try:
                    items = _list_items(value, self.js, self)
                except _Unreadable:
                    items = None
                if items is None:
                    opaque = True
                else:
                    bases.append(items)
        if bases and opaque:
            # `cmd = ["git", "status"]` here, `cmd = build()` there: the second reads
            # as it did before, an unreadable list (first, so the ceiling never cuts it).
            bases.insert(0, [_SPLAT])
        result = [base + added for base in bases[:_MAX_VARIANTS]] or None
        self._lists[name] = result
        return result

    def lists_of(self, text: str) -> list[list] | None:
        """The literal lists the argument `text` stands for, if it names them: `cmd`,
        `cmd[1:]`, `cmd.slice(1)`."""
        m = _REF[self.js].fullmatch(text.strip())
        if m is None or m.group("head"):
            return None
        lists = self.lists(m.group("name"))
        if lists is None:
            return None
        return [items[1:] for items in lists] if m.group("tail") else lists

    def programs_of(self, text: str) -> list | None:
        """The programs the argument `text` stands for, if it is `cmd[0]` of a name
        that holds literal lists."""
        m = _REF[self.js].fullmatch(text.strip())
        if m is None or not m.group("head"):
            return None
        lists = self.lists(m.group("name"))
        return None if lists is None else [items[0] if items else None for items in lists]

    def same_name(self, first: str, second: str) -> bool:
        """Whether the arguments `first` and `second` both refer to one name (`cmd[0]`, `cmd`)."""
        a, b = _REF[self.js].fullmatch(first.strip()), _REF[self.js].fullmatch(second.strip())
        return a is not None and b is not None and a.group("name") == b.group("name")


def _argv_line(program, rest: list, js: bool) -> str | None:
    """The Bash line of `program` with the elements `rest`, when the program is git or
    a shell (see launched_commands); None otherwise."""
    if not isinstance(program, str) or _DYNAMIC in program or (js and "${" in program):
        return None
    name = program.rsplit("/", 1)[-1]
    if name == "git":
        return " ".join([shlex.quote(program)] + [_shell_word(item, js) for item in rest])
    if name in SHELL_INTERPRETERS:
        return _shell_payload(rest)
    return None


def _list_readings(arg: str, js: bool, names: _Names | None, unread: bool) -> list[list] | None:
    """The readings of the argument `arg` as a list: a literal list, and if a `*name`
    in it holds one literal list also the list with it spliced in; or the lists a name
    holds (_Names.lists_of). A name that holds only literal lists is read as those
    lists and nothing else: adding the unreadable reading too made `spawn("git", args)`
    with `args = ["status"]` a `git $DYNAMIC`, which a project rule on `$` turned into a
    confirmation for harmless code (2026-12-14). Where the name is also assigned
    something unreadable, _Names.lists already puts the unreadable reading first.
    `unread` is kept for the callers' signature and no longer changes the result.
    None if `arg` is neither a list nor a name that holds one. Raises _Unreadable."""
    plain = _list_items(arg, js)
    if plain is not None:
        if names is None or not any(item is _SPLAT for item in plain):
            return [plain]
        spliced = _list_items(arg, js, names)
        return [plain] if spliced == plain else [spliced, plain]
    lists = names.lists_of(arg) if names is not None else None
    if lists is None:
        return None
    return lists


def _argv_commands(arguments: list[str] | None, js: bool, spec: tuple[int, int | None, bool, bool], names: _Names) -> list[str]:
    """The commands a call with an argument list launches without a shell, as Bash
    lines, when the program is git or a shell (see launched_commands): one for each
    reading, when the list comes from a name assigned more than once. `arguments` are
    the call's positional ones (_positional)."""
    program_at, list_at, repeats_name, spread = spec
    if arguments is None or len(arguments) <= program_at:
        return []
    variants: list[tuple[object, list]] = []
    try:
        lines = _list_readings(arguments[program_at], js, names if list_at is None else None, False)
        if lines is not None or list_at is None:
            # The whole command line in one list: `subprocess.run(["git", …])`,
            # `subprocess.run(cmd)`.
            variants = [(line[0] if line else None, line[1:]) for line in lines or ()]
        else:
            pairs: list[tuple[object, list]]
            if spread:
                # `create_subprocess_exec("git", *args)`, `create_subprocess_exec(*cmd)`.
                lines = [[]]
                for argument in arguments[program_at:]:
                    if argument.startswith("*"):
                        more = _list_readings(argument[1:].strip(), js, names, True) or [[_SPLAT]]
                    else:
                        more = [[_first_argument(argument, js)]]
                    lines = [line + extra for line in lines for extra in more][:_MAX_VARIANTS]
                pairs = [(line[0] if line else None, line[1:]) for line in lines]
            else:
                given_program = arguments[program_at]
                programs = names.programs_of(given_program) or [_first_argument(given_program, js)]
                given = arguments[list_at] if len(arguments) > list_at else None
                if given is not None:
                    rests = _list_readings(given, js, names, True)
                    if rests is None:
                        # `spawn("git", args)`: arguments nobody can read. An options
                        # object in their place (`execFile("git", {cwd})`) is no argument.
                        rests = [[]] if given.startswith("{") or given in ("null", "undefined") else [[_SPLAT]]
                else:
                    rests = [[]]
                if given is not None and names.same_name(given_program, given) and len(rests) == len(programs) + 1:
                    # `os.execvp(cmd[0], cmd)`: program and list come from the same
                    # assignment (rests[0] is the unreadable list of _list_readings).
                    pairs = list(zip(programs, rests[1:]))
                else:
                    pairs = [(program, rest) for program in programs for rest in rests]
            for program, rest in pairs:
                if repeats_name and rest and rest[0] is not _SPLAT:
                    rest = rest[1:]
                variants.append((program, rest))
    except _Unreadable:
        return []
    lines_found = (_argv_line(program, rest, js) for program, rest in variants[:_MAX_VARIANTS])
    return [line for line in lines_found if line is not None]


def _shell_strings(args: str, arguments: list[str] | None, js: bool, names: _Names | None) -> list[str | None]:
    """The strings a launcher with a shell hands to it: the first argument. In Python,
    if that is a list, its first element: `/bin/sh -c` runs it, and the others become
    `$0`, `$1`. In Node `spawn`/`execFile` join the program and the argument list with
    spaces, and the shell receives the joined line. `arguments` are the positional
    ones of `args` (_positional); with `names`, given only to the launchers that take
    a list (`subprocess.*`, `spawn`/`execFile`), a list may come from a name."""
    before = _first_argument(arguments[0] if arguments else args, js)
    try:
        if arguments and not js:
            lists = _list_readings(arguments[0], js, names, False)
            if lists is not None:
                return [items[0] if items and isinstance(items[0], str) else None for items in lists]
        if arguments and len(arguments) > 1 and js:
            first = _first_argument(arguments[0], js)
            lists = _list_readings(arguments[1], js, names, False)
            if lists is not None and first is not None:
                joined = [" ".join([first] + [item if isinstance(item, str) else _DYNAMIC for item in items]) for items in lists]
                # A list from a name adds to the reading of before, the program alone.
                return joined if _list_items(arguments[1], js) is not None else joined + [before]
    except _Unreadable:
        pass
    return [before]


def launched_commands(src: str, js: bool, depth: int = 0, raw_mode: bool = False, names: _Names | None = None) -> list[str]:
    """The commands that the code `src` (Python if `js` is false, JavaScript if true)
    launches, as Bash lines, for the same rules as a Bash command.

    The strings it passes to a call that runs them as a shell command: `os.system`,
    `os.popen`, `subprocess.*(…, shell=True)`, `child_process.exec`/`execSync`, and
    also `eval`/`exec` of a literal, which are code in turn.

    And, since 2026-12-14, an argument list launched without a shell, but only when
    the program is git or a shell. In a project whose `ask_commands` confirm every
    push to main, a review showed that `python3 - <<'PY'` with
    `subprocess.run(["git", "push", "origin", "HEAD:main"])` pushed with no
    question asked: a list was never read, and with it went the built-in rules on
    git (the forced push, the remote branch deleted) and the project's own. The
    calls are `subprocess.run`/`call`/`check_call`/`check_output`/`Popen`,
    `os.exec*`, `os.spawn*`, `os.posix_spawn*` and `create_subprocess_exec` in
    Python, `spawn`/`spawnSync`/`execFile`/`execFileSync` in Node (see _ARGV).
      - git (`"git"` or a literal path ending in `/git`): the elements are joined
        into one line, the literal ones quoted with shlex.quote, what cannot be read
        (a variable, an expression, the `{…}` of an f-string) as an unquoted
        `$DYNAMIC`, the way a variable stands in a shell line: a project rule that
        wants a confirmation when a git command contains a `$` sees it. A list read
        only in part (`["git", "push"] + extra`, `*rest`) ends in `$DYNAMIC`, and
        one whose arguments cannot be read at all (`spawn("git", args)`) gives
        `git $DYNAMIC`.
      - a shell (`bash`, `sh`, `zsh`, `dash`, `ksh`, `ash`, also as a path) with `-c`
        and a string: that string, which is a Bash command. A string with no literal
        at all is not judged, as with `shell=True`.
    Any other program (`ls`, `rm`, `python`, `sys.executable`) is not judged: its
    arguments are no shell line, and reading them as one would be guessing. The same
    holds for a program nobody can read (`[GIT, "push"]`). Where a `shell` option
    may be on (`shell=True`, `shell=sys.platform == "win32"`) both readings count:
    on Windows a list with `shell=True` is joined into one line.

    A second round on the same day, again from a review, closed the common shapes
    that still went unseen, with the same criterion (only git and the shells):
      - the list in a name (_Names): `cmd = ["git", "push", …]` and then
        `subprocess.run(cmd)`, `Popen(cmd)`, `os.execvp("git", cmd)`,
        `os.execvp(cmd[0], cmd)`, `create_subprocess_exec(*cmd)`,
        `spawn("git", args)` and `spawn(cmd[0], cmd.slice(1))` with
        `const`/`let`/`var args = […]`; also `cmd: list[str] = […]`, a tuple,
        `shlex.split("…")`, a `for` over literal lists, `[*GIT, "push"]` with
        `GIT = [...]`, `self.cmd`/`this.args` of an attribute assigned in the code.
        Every literal list assigned to the name counts, wherever it is; what the code
        adds (`append`, `extend`, `insert`, `+=`, `push`, `cmd = cmd + […]`) goes at
        the end, `$DYNAMIC` where it cannot be read. A name only adds readings: the
        one of before (`git $DYNAMIC` for `spawn("git", args)`) stays. A name without
        a literal list (a parameter, `cmd = build()`) is read as before, and a list
        no launcher receives does not count;
      - `args=` of `subprocess.*` as a keyword, also after the others, with a list,
        a name or (with `shell=True`) a string;
      - a launcher under another name (_launcher_aliases): `from subprocess import
        run as r`, `from os import system as sh`, `const { spawn: sp } =
        require(…)`, `import { execSync as sh } from …`, `sh = os.system`,
        `const run = promisify(exec)`;
      - the options in front of `-c`/`-e` (INLINE_CODE): `python3 -u -W ignore
        -X dev -c`, `node -r ./setup.js --input-type=module --no-warnings -e`.
    At most _MAX_VARIANTS readings per call. Still out of scope, stated: code that
    reaches the interpreter by pipe, herestring or `printf … |`; more than one heredoc
    on the same line; a wrapper in front of git in the list (`env`, `command`,
    `sudo`, `timeout`, `nice`, `exec`); `sh -c` that runs `"$@"`; a program from a
    name (`[GIT, "push"]` with `GIT = "git"`); a command string in a name
    (`cmd = "git push …"; os.system(cmd)`); a list returned by a function or built
    by a comprehension, a JavaScript ternary, an alias of an alias, `spawn(...cmd)`;
    a list joined to a name (`["git"] + args`, `["x"].concat(a)`) or reached in two
    steps (`b = a`, `list(a)`, `d["k"]`, `**kw`, a tuple assignment `cmd, n = […], 1`),
    a git subcommand or option held by a string constant (`sub = "push"`);
    interpreters other than `python…` and `node` (ipython, pypy, bun, deno, tsx,
    `uv run`, `poetry run`); code of `-c`/`-e` that is not a literal
    (`python3 -c "$(cat x.py)"`).

    Comments and strings that nobody passes do not count. If the read gets tangled
    (a string that does not close), the text is reread *without* skipping comments
    and strings: more false alarms, never a gap."""
    found: list[str] = []
    seen: set[str] = set()  # the same command twice is judged once
    if depth > MAX_DEPTH:
        return found
    names = names or _Names(src, js)
    call = _CALLS[js]
    i, n = 0, len(src)
    try:
        while i < n:
            c = src[i]
            if not raw_mode:
                if (c == "#" and not js) or (js and src.startswith("//", i)):
                    j = src.find("\n", i)
                    i = n if j < 0 else j
                    continue
                if js and src.startswith("/*", i):
                    j = src.find("*/", i + 2)
                    i = n if j < 0 else j + 2
                    continue
                if c in "'\"" or (js and c == "`"):
                    end = _string_end(src, i, js)
                    if js and c == "`":
                        for e in re.finditer(r"\$\{([^{}]*)\}", src[i:end]):
                            found += launched_commands(e.group(1), js, depth + 1, raw_mode, names)
                    i = end
                    continue
            m = None
            if (c.isalpha() or c in "_$") and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in "_$")):
                m = call.match(src, i)
                if m is None and names.aliases:
                    # A launcher under another name (_launcher_aliases).
                    m = _CALL_NAME.match(src, i)
                    m = m if m and m.group("n") in names.aliases else None
            if not m:
                i += 1
                continue
            end = _call_end(src, m.end(), js, comments=not raw_mode)
            args = src[m.end():end]
            if not raw_mode and ("/" if js else "#") in args:
                args = _without_comments(args, js)
            name = names.aliases.get(m.group("n"), m.group("n"))
            commands: list[str | None] = []
            if name == "eval" or (name == "exec" and not js):
                literal = _first_argument(args, js)
                if literal is not None:
                    found += launched_commands(literal, js, depth + 1, raw_mode)
            else:
                # `subprocess.run(args=[…])`: the keyword is the first argument.
                arguments = _positional(args, js, "args" if not js and name in _WITH_SHELL[js] else None)
                if name in _ALWAYS_SHELL[js] or (name in _WITH_SHELL[js] and _SHELL_ON.search(args)):
                    commands += _shell_strings(args, arguments, js, names if name in _WITH_SHELL[js] else None)
                # Also with a shell: `shell=` may be decided at run time, and on
                # Windows a list with shell=True is joined into one line.
                if name in _ARGV[js]:
                    commands += _argv_commands(arguments, js, _ARGV[js][name], names)
            for command in commands:
                if command is not None and command.strip() and command not in seen:
                    seen.add(command)
                    found.append(command)
            i = m.end()
    except _Unreadable:
        return launched_commands(src, js, depth, True, names) if not raw_mode else found
    return found


def judge_launched(commands: list[str], config: dict, cwd: str, depth: int) -> None:
    """Judges the commands some code launches (launched_commands) as Bash commands,
    one level down. A block stops at once; a confirmation waits for the commands
    after it, one of which may block."""
    pending: Decision | None = None
    for command in commands:
        try:
            check_bash(command, config, cwd, depth + 1)
        except Decision as found:
            decision = Decision(found.verdict, f"inside a command that the code launches ({command[:70]!r}): {found.reason}")
            if found.verdict == "deny":
                raise decision from None
            pending = pending or decision
    if pending is not None:
        raise pending


def check_code_in_heredocs(text: str, config: dict, cwd: str, depth: int) -> None:
    """A Python or Node heredoc that passes a literal string to `os.system`,
    `subprocess.*(…, shell=True)`, `child_process.exec`: that string is a shell
    command, and is judged with the same checks as a Bash command. So is the
    argument list it launches git or a shell with (see launched_commands). Also
    applies if the program comes from the stdin of `python3 -c 'exec(input())'`.
    With the depth ceiling of `check_inline_shell`."""
    if depth >= MAX_DEPTH or "<<" not in text:
        return
    pending: list[Decision] = []

    def look(m: re.Match, receiver: tuple[str, list[str], bool]) -> bool:
        name, args, _ = receiver
        js = name == "node"
        if not (js or re.fullmatch(r"python[\d.]*", name)):
            return False
        code = _inline_code(m, args)
        # With `-c`/`-e` the body is the program only if the code reads it from stdin.
        if code is not None and not READS_STDIN.search(code):
            return False
        try:
            judge_launched(launched_commands(m.group("body"), js), config, cwd, depth)
        except Decision as found:
            if found.verdict == "deny":
                raise
            pending.append(found)  # a later heredoc may block
        return False

    rewrite_heredoc(text, look)
    if pending:
        raise pending[0]


def check_code_inline(text: str, config: dict, cwd: str, depth: int) -> None:
    """The code of `python3 -c '…'` and `node -e '…'`: what it launches is judged as in
    a heredoc (check_code_in_heredocs). Until 2026-12-14 only the protected paths
    were looked at there (judge_inline_code), and `python3 -c 'import subprocess;
    subprocess.run(["git", "push", …])'`, like `python3 -c 'import os;
    os.system("…")'`, launched its command unseen. The bodies of the heredocs aimed
    at an interpreter are left out: a `python3 -c` inside a Python string is text, and
    if that code launches it, check_code_in_heredocs judges it, `-c` included."""
    if depth >= MAX_DEPTH or not INLINE_CODE.search(text):
        return
    text = strip_interpreter_heredocs(text)
    commands: list[str] = []
    for m in INLINE_CODE.finditer(text):
        interpreter = inline_interpreter(m)
        if interpreter is None:
            continue
        code = m.group("code")
        # Between double quotes the shell drops the backslash in front of \ " $ `.
        code = code[1:-1] if code.startswith("'") else re.sub(r'\\([\\"$`])', r"\1", code[1:-1])
        commands += launched_commands(code, interpreter == "node")
    judge_launched(commands, config, cwd, depth)


def syntax_only(match: re.Match) -> bool:
    """`bash -n script.sh`: the shell reads the script and checks its syntax,
    without running any of it. Scanning it as if it started stopped precisely the
    check one does before launching it (false positive of 2026-10-03/04).
    With -i the shell is interactive and -n no longer applies."""
    if not re.fullmatch(r"(?:ba|z|da|k)?sh", match.group("interp")):
        return False
    letters = "".join(f[1:] for f in match.group("flags").split() if re.fullmatch(r"-[a-zA-Z]+", f))
    return "n" in letters and "i" not in letters


# Init scripts of the version managers, `source`d to get a toolchain on PATH.
# They contain `rm -rf` on their own variables, so the scan asked for confirmation
# 35 times in October 2026 for `source ~/.nvm/nvm.sh && node …`. Sourced from
# their install location they are the tool, not a project script; /guardrail:approve
# cannot cover them because it refuses paths outside the project.
ENV_MANAGER_INIT_HOME = {
    ".nvm/nvm.sh", ".nvm/bash_completion", ".cargo/env", ".sdkman/bin/sdkman-init.sh",
    ".asdf/asdf.sh", ".rvm/scripts/rvm", ".fnm/fnm.sh", ".volta/load.sh",
}
ENV_MANAGER_INIT_SYSTEM = {
    "/usr/share/nvm/init-nvm.sh", "/usr/share/nvm/nvm.sh", "/usr/local/share/nvm/nvm.sh",
    "/usr/local/opt/nvm/nvm.sh", "/opt/homebrew/opt/nvm/nvm.sh", "/usr/share/rvm/scripts/rvm",
}


def env_manager_init(path: Path) -> bool:
    if str(path) in ENV_MANAGER_INIT_SYSTEM:
        return True
    # As written (`~/.nvm/nvm.sh`) and as resolved: `~/.nvm` may be a link.
    candidates = [relative_to_home(path)]
    try:
        candidates.append(path.relative_to(Path.home()))
    except ValueError:
        pass
    return any(rel is not None and rel.as_posix() in ENV_MANAGER_INIT_HOME for rel in candidates)


class OutOfTime(BaseException):
    """Raised by the timer of `in_time`. Not an Exception: no handler on the way must
    take it for an error of its own."""


def in_time(work: Callable[[], None], until: float) -> bool:
    """Runs `work` and says whether it was over `until` seconds from the start of the hook.

    Several rules look from every position to the end of the text, so their cost grows
    with the square of the size: on a small machine a 200 KiB script took 16 to 20 s
    (2026-12-20). Inside another call the outer timer rules. Where there is no
    setitimer (Windows) `work` just runs.
    """
    if not hasattr(signal, "setitimer") or signal.getitimer(signal.ITIMER_REAL)[0]:
        work()
        return True

    def expired(*_: object) -> None:
        raise OutOfTime

    previous = signal.signal(signal.SIGALRM, expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, max(until - (time.monotonic() - STARTED), 0.01))
        work()
        return True
    except OutOfTime:
        return False
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def is_compiled(data: bytes) -> bool:
    """`./.venv/bin/python`, `./node_modules/.bin/esbuild`: a program, not a script. A
    script with data glued to its end (a self-extracting installer) has a shebang."""
    return b"\0" in data[:8192] and not data.startswith(b"#!")


def compiled_program(path: Path) -> bool:
    with open(path, "rb") as handle:
        return is_compiled(handle.read(8192))


# Where the machine's own programs are installed. A command run from there by its path
# (`/usr/bin/gradle`) is the same tool that PATH finds by its name (`gradle`), and
# a name alone is not read either: it is the system's, not the project's.
SYSTEM_PROGRAMS = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/", "/snap/", "/nix/store/")
OTHER_INTERPRETER = re.compile(r"(?P<name>python|node|php|perl|ruby)[\d.]*")
# A word the line does not spell out: a variable, a substitution, a glob.
NOT_LITERAL = re.compile(r"[$`*?\[\]{}]")
# The commands for which the body of a heredoc is shell code run here.
HEREDOC_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "ash", "source", "."})


class ScriptOptions(NamedTuple):
    no_script: str  # short options after which no script is run: code, module, syntax check
    values: str  # short options that take a value, the next word if nothing is attached
    script_value: str = ""  # short options whose value is the script (`php -f x.php`)
    long_no_script: frozenset[str] = frozenset()
    long_values: frozenset[str] = frozenset()


INTERPRETER_OPTIONS = {
    "python": ScriptOptions("cm", "WX", long_values=frozenset({"--check-hash-based-pycs"})),
    "node": ScriptOptions(
        "epc", "rC", long_no_script=frozenset({"--eval", "--print", "--check", "--test", "--run"}),
        long_values=frozenset({"--require", "--import", "--loader", "--experimental-loader", "--input-type", "--conditions", "--title"}),
    ),
    "php": ScriptOptions("rRBEFlsSaivmhw", "cdzt", script_value="f"),
    "perl": ScriptOptions("eEc", "IMm"),
    "ruby": ScriptOptions("ec", "IrCE"),
}


def interpreter_operand(args: list[str], spec: ScriptOptions) -> str | None:
    """`python3 [options] x.py`: the script; "-" when the code comes from stdin; None
    when no script runs (`-c`, `-m`, `node -e`, `php -l`)."""
    index = 0
    while index < len(args):
        word = args[index]
        index += 1
        if word == "--":
            break
        if word == "-" or not word.startswith("-"):
            return word
        if word.startswith("--"):
            base, equals, _ = word.partition("=")
            if base in spec.long_no_script:
                return None
            if base in spec.long_values and not equals:
                index += 1
            continue
        for k, letter in enumerate(word[1:], 1):
            if letter in spec.no_script:
                return None
            if letter in spec.script_value:
                return word[k + 1:] or (args[index] if index < len(args) else None)
            if letter in spec.values:
                if k == len(word) - 1:
                    index += 1
                break
    return args[index] if index < len(args) else "-"


def shell_operand(args: list[str]) -> str | None:
    """`bash [options] x.sh`: the script; "-" when the code comes from stdin (`bash`,
    `bash -s`, `bash -`); None with `-c`, whose string check_inline_shell reads, and
    with `-n`, which only checks the syntax (see syntax_only)."""
    index, letters = 0, ""
    while index < len(args):
        word = args[index]
        if word == "-":
            return "-"
        index += 1
        if word == "--":
            break
        if word in SHELL_OPTIONS_WITH_ARGUMENT:
            index += 1
        elif word.startswith("--"):
            continue
        elif len(word) > 1 and word[0] in "-+":
            letters += word[1:]
            # `-euo pipefail`: the last letter of a cluster takes the next word.
            if word[-1] in "oO":
                index += 1
        else:
            index -= 1
            break
    if "c" in letters or ("n" in letters and "i" not in letters):
        return None
    return "-" if "s" in letters or index >= len(args) else args[index]


def script_operand(command: list[str]) -> tuple[str | None, str]:
    """The script that a command, written plainly, runs, and how: "shell", "other", "sourced"
    or "direct". "-" when the code comes from stdin, None when no script runs."""
    first, name = command[0], os.path.basename(command[0])
    if name in SHELL_INTERPRETERS:
        return shell_operand(command[1:]), "shell"
    if (interpreter := OTHER_INTERPRETER.fullmatch(name)):
        return interpreter_operand(command[1:], INTERPRETER_OPTIONS[interpreter.group("name")]), "other"
    if first in ("source", "."):
        return (command[1] if len(command) > 1 else None), "sourced"
    if "/" in first and not first.startswith(SYSTEM_PROGRAMS):
        return first, "direct"
    return None, ""


def segment_words(segment: str) -> tuple[list[str], str | None]:
    """The words of a simple command without its redirections, and the file that
    `<` gives it as stdin. `segment` comes from real_segments: a `<` or `>` left in
    it is a real one, the quoted ones are already `_`."""
    # `2>/dev/null`: the descriptor is part of the redirection, not a word.
    segment = re.sub(r"(^|\s)\d+(?=[<>])", r"\1", segment)
    lexer = shlex.shlex(segment, punctuation_chars="<>", posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError:
        return [], None
    words: list[str] = []
    stdin = None
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token and set(token) <= set("<>"):
            if token == "<" and index + 1 < len(tokens):
                stdin = tokens[index + 1]
            index += 2
            continue
        words.append(token)
        index += 1
    return words, stdin


def changed_directory(where: str | None, target: str) -> str | None:
    """Where `cd target` leads from `where`; None if the line does not say."""
    if target == "-" or NOT_LITERAL.search(target):
        return None
    target = os.path.expanduser(target)
    if os.path.isabs(target):
        return target
    return None if where is None else os.path.join(where, target)


def scripts_by_words(text: str, cwd: str) -> list[tuple[Path, str]]:
    """The scripts the line runs, found word by word: (path, kind), see invoked_scripts.

    The regexes of invoked_scripts want the interpreter or the `./` right after a
    separator, and a relative path is read from where the hook starts. Common forms
    went unread: after a `cd`, behind `timeout`, `nohup`, `env`, `FOO=1`, `then`,
    `!`, with `/bin/bash`, `bash -o pipefail`, by a path without `./`, with the
    script on stdin (`bash < x.sh`, `cat x.sh | bash`). Replayed on 79,744 commands
    of two machines on 2026-12-21, reading them changes 278 outcomes: 248
    confirmations and 30 blocks that did not happen. Here the command is
    the one real_command finds behind keywords, assignments and launchers, a relative
    path is read from where the line's `cd`s lead (not those inside parentheses that
    have closed), and a path that is not literal is not read: the regexes still do,
    as before, so this only adds scripts.

    The body of a heredoc is read only when a shell receives it. For `python3 - <<EOF`
    it is Python, and in the replay of 2026-12-21 the path of an `open("data/x.json")`
    became a command, and the JSON a script; for `ssh host bash <<EOF` it is the other
    machine's. What the shell expands in a body with an unquoted tag stays."""
    text = rewrite_heredoc(text, lambda m, receiver: receiver[0] not in HEREDOC_SHELLS)
    whole = real_segments(text, whole=True)
    if whole is None:
        return []
    found: list[tuple[Path, str]] = []
    where: str | None = cwd or os.getcwd()
    # At each `(`: the folder to go back to, and the command it interrupts if it is a
    # substitution (`$(`, `<(`, `>(`). After its `)` that command goes on: in
    # `diff <(cat a) docs/a.md` the path is an argument of diff, not a command.
    opened: list[tuple[str | None, str | None]] = []
    current = ""  # the command being read, with its substitutions as `$_`
    catted: list[str] = []  # what `cat` sends down the pipe that follows it
    piped: list[str] = []  # what arrives on stdin from the pipe in front
    pieces = re.split(r"(\|\||&&|;;|\|&|[;|&()\n])", whole[0])
    for position, piece in enumerate(pieces):
        if position % 2:
            resumed = None
            if piece == "(":
                opened.append((where, current if current.endswith(("$", "<", ">")) else None))
            elif piece == ")" and opened:
                where, resumed = opened.pop()
            current = "" if resumed is None else resumed + ("_" if resumed.endswith("$") else "$_")
            piped, catted = (catted if piece == "|" else []), []
            continue
        current += piece
        words, stdin = segment_words(current)
        command = real_command(words)[0]
        if not command:
            continue
        first, name = command[0], os.path.basename(command[0])
        if first in ("cd", "pushd"):
            operands = [w for w in command[1:] if w == "-" or not w.startswith("-")]
            where = changed_directory(where, operands[0] if operands else "~")
            continue
        if first == "popd":
            where = None
            continue
        if name == "cat":
            catted = [w for w in command[1:] if not w.startswith("-")]
            continue
        operand, kind = script_operand(command)
        if operand == "-":
            names = ([stdin] if stdin else []) + piped
        else:
            names = [operand] if operand else []
        for raw in names:
            if NOT_LITERAL.search(raw):
                continue
            path = os.path.expanduser(raw)
            if not os.path.isabs(path):
                if where is None:
                    continue
                path = os.path.join(where, path)
            script = Path(path)
            if kind == "sourced":
                found.append((script, "init" if env_manager_init(script) else "shell"))
            else:
                found.append((script, kind))
    return found


def invoked_scripts(
    text: str, cwd: str, kinds: dict[Path, str] | None = None, large: list[Path] | None = None, by_words: bool = True
) -> list[Path]:
    """The scripts the command runs. `kinds`, if given, is filled with how each one
    is run: "shell" (sh/bash/zsh…, `source`, `.`), "other" (python, node, php…),
    "direct" (`./x`: the shebang decides) or "init" (a version manager's init
    script, sourced from where it is installed). Those above SCRIPT_MAX_BYTES are not
    in the list: they go to `large`, if given. The regexes find the forms written
    most often, scripts_by_words the others: on a command line, not in the text of a
    script (`by_words=False`), where reading word by word costs about half a second
    every 128 KiB of the time the hook has, and where a relative path is relative to a
    folder the hook does not know."""
    found: list[Path] = []

    def add(path: Path, kind: str) -> None:
        try:
            if not path.is_file():
                return
            where = found
            if path.stat().st_size > SCRIPT_MAX_BYTES:
                if large is None or (kind == "direct" and compiled_program(path)):
                    return
                where = large
            if path not in where:
                where.append(path)
                if kinds is not None:
                    kinds[path] = kind
        except OSError:
            return

    for regex in (SCRIPT_BY_INTERPRETER, SCRIPT_DIRECT, SCRIPT_SOURCED):
        for match in regex.finditer(text):
            if regex is SCRIPT_BY_INTERPRETER and syntax_only(match):
                continue
            if regex is SCRIPT_BY_INTERPRETER:
                kind = "shell" if match.group("interp").endswith("sh") else "other"
            else:
                kind = "shell" if regex is SCRIPT_SOURCED else "direct"
            raw = match.group("path").strip("\"'")
            if "$" in raw:
                continue
            path = Path(os.path.expanduser(raw))
            if not path.is_absolute():
                path = Path(cwd or os.getcwd()) / path
            if regex is SCRIPT_SOURCED and env_manager_init(path):
                kind = "init"
            add(path, kind)
    for path, kind in scripts_by_words(text, cwd) if by_words else ():
        add(path, kind)
    return found


# A folder that the script finds out when it runs: `$HERE`, `${0%/*}`, `$(dirname "$0")`,
# `$(cd "$(dirname "$0")/.." && pwd)`. What may follow, `/lib/x.sh`, is literal.
FOLDER_FOUND_AT_RUN_TIME = re.compile(r"(?:\$\w+|\$\{[^{}]*\}|\$\(.*\)|`[^`]*`)(?:/(?P<rest>[^$`*?\[\]{}]*))?", re.S)
MACHINE_FOLDERS = (*SYSTEM_PROGRAMS, "/etc/")


def scripts_launched_by(script: Path, code: str, cwd: str) -> list[tuple[Path, str]]:
    """The scripts that a shell script runs in its turn, and how: (path, kind).

    Where it runs them from is not always written: it may start from its own folder, or
    from one it finds out. A path is looked for where the `cd`s of the script lead, then in
    the folder of the session, in the script's own and in those above it, up to the
    project; the first file found is taken for the one it means. What is installed with
    the machine (`. /lib/lsb/init-functions`) is not read, like the programs in PATH."""
    root = project_root(cwd)
    session = Path(cwd or os.getcwd())
    own = [script.parent]
    if root is not None and is_inside(script, root):
        own += [folder for folder in script.parent.parents if is_inside(folder, root)]
    start = [session, *own]
    where = start
    found: dict[Path, str] = {}

    def folders(raw: str) -> tuple[list[Path], str] | None:
        """Where `raw` may start from, and the rest of it; None if it cannot be told."""
        raw = re.sub(r"^\$(?:HOME|\{HOME\})(?=/|$)", "~", raw)
        if (m := FOLDER_FOUND_AT_RUN_TIME.fullmatch(raw)):
            return [*own, *where], m.group("rest") or "."
        return None if NOT_LITERAL.search(raw) else ([*where, *start], os.path.expanduser(raw))

    def read(text: str, depth: int) -> None:
        nonlocal where
        for shell_command in shell_commands(text):
            command = plain_command(shell_command.values)[0]
            if not command:
                continue
            if command[0] in ("cd", "pushd", "popd"):
                operands = [w for w in command[1:] if not w.startswith("-")]
                target = folders(operands[0]) if operands and command[0] != "popd" else None
                where = list(dict.fromkeys(folder / target[1] for folder in target[0]))[:20] if target else start
                continue
            if depth < MAX_DEPTH:
                for string in strings_of(command, shell_command.here, remote=False):
                    read(string, depth + 1)
            if os.path.basename(command[0]) == "find":
                run = next((n for n, w in enumerate(command) if w in FIND_EXEC), len(command))
                if not (command := without_prefixes(command[run + 1:])):
                    continue
            raw, kind = script_operand(command)
            if raw in (None, "", "-") or (target := folders(raw)) is None:
                continue
            for folder in dict.fromkeys(target[0]):
                path = Path(os.path.normpath(folder / target[1]))
                try:
                    if not path.is_file():
                        continue
                except OSError:
                    continue
                if not str(path).startswith(MACHINE_FOLDERS):
                    if kind == "sourced":
                        kind = "init" if env_manager_init(path) else "shell"
                    found.setdefault(path, kind)
                break

    read(code, 0)
    return list(found.items())


def read_script(path: Path, kind: str = "") -> tuple[str, frozenset[str]] | None:
    """The text of a script and its fingerprints; None if there is nothing to judge: a
    file that cannot be read, or a compiled program launched directly.

    Not every script is UTF-8, and the shell does not care: until 2026-12-20 one Latin-1
    letter in a comment was enough for a script to pass unread. The bytes
    that are not UTF-8 become a replacement character: no rule is about them.

    The fingerprint is the one `sha256sum` prints. For a UTF-8 file that of the text
    with its line endings as `\\n` counts too: the same script checked out on Windows.
    """
    try:
        data = path.read_bytes()
    except OSError:
        return None
    fingerprints = {hashlib.sha256(data).hexdigest()}
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        if kind == "direct" and is_compiled(data):
            return None
        text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    else:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        fingerprints.add(hashlib.sha256(text.encode("utf-8")).hexdigest())
    return text, frozenset(fingerprints)


def script_approved(path: Path, fingerprints: frozenset[str], config: dict) -> str:
    """Is the script in `allow_scripts` of `.guardrail.json`?

    Four answers: "yes" (path and fingerprint match), "changed" (the path was
    approved, but the content is no longer that one), "no-fingerprint" (the entry
    does not declare a sha256, so it approves nothing), "no".

    The approval is tied to the **content**, not to the name: a script approved
    today and modified tomorrow asks for confirmation again. It is the difference
    between "I have read this script" and "I trust this file forever", and
    2026-09-11 was born from a deploy script nobody had reread.
    """
    outcome = "no"
    for entry in config["allow_scripts"]:
        if isinstance(entry, str):
            entry = {"path": entry}
        if not isinstance(entry, dict) or not entry.get("path"):
            continue
        if matches_any([str(entry["path"])], str(path)) is None:
            continue
        declared = str(entry.get("sha256", "")).lower()
        # Without a fingerprint nothing is exempted: declaring it is the way to say
        # "I have read *this* content".
        if not declared:
            outcome = "no-fingerprint"
            continue
        if declared in fingerprints:
            return "yes"
        outcome = "changed"
    return outcome


SHELL_SUFFIXES = {".sh", ".bash", ".zsh", ".ksh", ".dash"}
NON_SHELL_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".ts", ".php", ".pl", ".rb", ".r"}
# A full-line comment: never runs. `cmd  # note` is kept whole, `#` may be in a string.
COMMENT_LINE = re.compile(r"^[ \t]*#(?!!).*$", re.M)
SLASH_COMMENT_LINE = re.compile(r"^[ \t]*//.*$", re.M)
SLASH_COMMENT_SUFFIXES = {".js", ".mjs", ".cjs", ".ts", ".php"}


def without_python_docstrings(content: str) -> str:
    """Only the docstrings the parser finds (first statement of a module, class or
    function), blanked in place; every other string literal stays visible, since a
    triple-quoted argument of subprocess.run runs. A file that does not parse is
    left whole."""
    import ast

    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        return content
    # ast offsets count UTF-8 bytes: slice bytes, or a non-ASCII docstring would
    # take the code after it along.
    lines = content.encode("utf-8").split(b"\n")
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        body = node.body
        if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) and isinstance(body[0].value.value, str):
            doc = body[0]
            for ln in range(doc.lineno, doc.end_lineno + 1):
                line = lines[ln - 1]
                start = doc.col_offset if ln == doc.lineno else 0
                end = doc.end_col_offset if ln == doc.end_lineno else len(line)
                lines[ln - 1] = line[:start] + line[end:]
    return b"\n".join(lines).decode("utf-8", errors="replace")


def without_comment_lines(content: str, path: Path, shell: bool = True) -> str:
    """The script without its full-line comments (the shebang stays). On 2026-11-08
    `./deploy-ovh.sh` was denied because a comment in it quoted
    `python3 tools/deploy-ftp.py --remove <path>`, the command the project forbids.
    A Python file also loses its docstrings, where it keeps its usage text; a
    JavaScript or PHP file its `//` comment lines."""
    content = COMMENT_LINE.sub("", content)
    if shell:
        return content
    suffix = path.suffix.lower()
    if suffix == ".py":
        return without_python_docstrings(content)
    if suffix in SLASH_COMMENT_SUFFIXES:
        return SLASH_COMMENT_LINE.sub("", content)
    return content


def is_shell_script(path: Path, content: str, kind: str = "direct") -> bool:
    """`bash x.py` is shell, `python3 x.sh` is not: the interpreter on the command
    line decides. Run directly, the shebang decides, then the suffix; a file with
    neither (`~/.cargo/env`) is shell."""
    if kind in ("shell", "other"):
        return kind == "shell"
    first = content.split("\n", 1)[0]
    if first.startswith("#!"):
        return re.search(r"\b(?:ba|z|da|k|a)?sh\b", first) is not None
    suffix = path.suffix.lower()
    if suffix in SHELL_SUFFIXES:
        return True
    return suffix not in NON_SHELL_SUFFIXES


def approval_note(approval: str, path: Path) -> str:
    """Why an entry of allow_scripts for this script did not exempt it."""
    if approval == "changed":
        return (
            f" WARNING: {path.name} is in allow_scripts, but its content is no longer the approved "
            "one — the fingerprint in .guardrail.json does not match."
        )
    if approval == "no-fingerprint":
        return (
            f" Note: the allow_scripts entry for {path.name} does not declare a sha256, so it "
            "exempts nothing. Add the fingerprint of the script you read."
        )
    return ""


def check_unscanned(path: Path, kind: str, why: str, config: dict, name: str) -> str:
    """A script the rules did not read, for its size or for lack of time: the reason to
    ask for a confirmation, or "" if there is none.

    Up to 0.13.3 such a script passed without a word: a fixture that asks for a
    confirmation, padded to 300 KiB, was let through (2026-12-20). It came out when
    nvm 0.42.0 brought nvm.sh from 241 to 287 KB, and the project's deny_commands
    stopped applying to it. They are still looked for, which costs little. The other
    rules are not: only a person, or an approval tied to the content, answers for them.
    """
    approval = "no"
    searched = False

    def search() -> None:
        nonlocal approval, searched
        if (script := read_script(path)) is None:
            return
        content, fingerprints = script
        shell = is_shell_script(path, content, "shell" if kind == "init" else kind)
        code = re.sub(r"\\\n", " ", without_comment_lines(content, path, shell))
        code = strip_interpreter_heredocs(strip_data_heredocs(code))
        if pattern := matches_any(config["deny_commands"], project_rules_text(strip_commit_messages(code))):
            deny(
                f"the script {name} contains a forbidden command: command forbidden by the project "
                f"configuration (.guardrail.json, rule {pattern!r})."
            )
        approval = "yes" if kind == "init" else script_approved(path, fingerprints, config)
        searched = True

    try:
        if path.stat().st_size <= SCRIPT_SEARCH_MAX_BYTES:
            in_time(search, SEARCH_SECONDS)
    except OSError:
        pass
    if approval == "yes":
        return ""
    advice = "If it is launched often, /guardrail:approve ties an approval to its content."
    if not searched:
        advice = "Not even the project's deny_commands were looked for, so no approval can exempt it."
    return (
        f"the script {name} was not checked: {why}. Read it, show the user what it does, "
        f"and let them decide. {advice}{approval_note(approval, path)}"
    )


def check_scripts(text: str, config: dict, cwd: str) -> None:
    """A launched script is a command the hook would otherwise not see.

    The project regexes are written for a command line. In a shell script they
    see the code without its comment lines. In a Python, Node or PHP script they
    also lose the `//` comments and the triple-quoted strings, and only
    `deny_commands` (the "this is never launched" list) still applies: on
    2026-10-05 `python3 tools/deploy-ftp.py --dry-run x` (and `--help`) was denied
    because the usage text of the script quoted its own forbidden flag, nine
    times, until the agent gave up on the deploy altogether.

    A script that is not read to the end, because it is too large or the time is over,
    asks for a confirmation (check_unscanned): after the others, which may block.
    A confirmation waits for the scripts that follow on the line, too: until
    2026-12-21 the first script that asked answered for the line, and the
    deny_commands of a second one were never looked for.

    The scripts that a shell script launches are judged like it, at every level: until
    2026-12-22 `bash b.sh` asked and `bash a.sh`, which runs b.sh, passed.
    """
    kinds: dict[Path, str] = {}
    large: list[Path] = []
    unscanned: list[tuple[Path, str]] = []
    pending: Decision | None = None
    scripts = invoked_scripts(text, cwd, kinds, large)
    root = project_root(cwd)
    names: dict[Path, str] = {}  # of those launched by another script: the path, and by which
    chains: dict[Path, str] = {}
    unread = ""

    def follow(path: Path, code: str) -> None:
        for further, how in scripts_launched_by(path, code, cwd):
            if further in scripts or further in large:
                continue
            kinds[further] = how
            chains[further] = f"{chains[path]} > {path.name}" if path in chains else path.name
            shown = further.relative_to(root) if root is not None and further.is_relative_to(root) else further
            names[further] = f"{shown}, launched by {chains[further]},"
            if further.stat().st_size <= SCRIPT_MAX_BYTES:
                scripts.append(further)
            elif how != "direct" or not compiled_program(further):
                large.append(further)

    for position, path in enumerate(scripts):  # it grows: see follow
        if path in chains and (position >= MAX_SCRIPTS or time.monotonic() - STARTED > SCAN_SECONDS):
            unread = (
                f"{len(scripts) - position} scripts, launched by {chains[path]}, were not checked: there are more than the hook "
                "has time to read. Read them, show the user what they do, and let them decide."
            )
            break
        kind = kinds.get(path, "direct")
        if (script := read_script(path, kind)) is None:
            continue
        content, fingerprints = script
        # A version manager's init script counts as read and approved: the project's
        # deny_commands and the removal of .guardrail.json still apply to it, the
        # confirmations on its own `rm -rf "${NVM_DIR}/…"` do not.
        approval = "yes" if kind == "init" else script_approved(path, fingerprints, config)
        shell = is_shell_script(path, content, "shell" if kind == "init" else kind)
        rules = config if shell else {**config, "ask_commands": []}
        code = without_comment_lines(content, path, shell)
        outside, Sudo.shows = Sudo.shows, False
        try:
            if shell and kind != "init":
                in_time(lambda: follow(path, code), SCAN_SECONDS)
            if not in_time(lambda: check_bash(code, rules, cwd, depth=1, shell=shell), SCAN_SECONDS):
                unscanned.append((path, f"reading its {len(content) // 1024} KiB takes longer than the hook has"))
        except Decision as found:
            # `deny_commands` is not exempted: it is the "this is never launched"
            # list, and applies even inside an approved script. The same for the
            # removal of .guardrail.json: a script does not turn guardrail off.
            if found.reason.startswith("command forbidden by the project configuration") or TURNS_GUARDRAIL_OFF in found.reason:
                deny(f"the script {names.get(path, path.name)} contains a forbidden command: {found.reason}")
            if approval == "yes" or pending is not None:
                continue
            pending = Decision(
                "ask",
                f"the script {names.get(path, path.name)} contains a command that guardrail would block if launched "
                f"directly — {found.reason} Read it, show it to the user, and let them decide."
                f"{approval_note(approval, path)}",
            )
        finally:
            Sudo.shows = outside
    limit = SCRIPT_MAX_BYTES // 1024
    unscanned += [(path, f"it is over the {limit} KiB the hook reads") for path in large]
    reasons = [check_unscanned(path, kinds.get(path, "direct"), why, config, names.get(path, path.name)) for path, why in unscanned]
    if pending is not None:
        raise pending
    for reason in filter(None, [*reasons, unread]):
        ask(reason)


# ---------------------------------------------------------------------------
# Bash: the main function
# ---------------------------------------------------------------------------

# Shell interpreters that accept code as a *string*. `python`, `node` and the
# like stay out: their argument is not shell, and guessing its meaning would be
# worse than declaring the limit.
SHELL_INTERPRETERS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "ash"})
# ssh options that carry a value: that value is not the command.
SSH_VALUE_FLAGS = frozenset({"-o", "-p", "-i", "-l", "-F", "-b", "-c", "-D", "-E", "-e", "-I",
                             "-J", "-L", "-m", "-O", "-Q", "-R", "-S", "-W", "-w"})
MAX_DEPTH = 4


def inline_shell_payloads(text: str, remote: bool = True) -> list[str]:
    """The strings the line passes to a shell: those of shell_strings, and those that the
    older reading finds (_payloads_by_tokens), which stops at the first quote it
    cannot pair and does not know `bash -euo pipefail -c`, `D=$(date); ssh …`,
    `out="$(ssh …)"` or `\\$X` between double quotes (review of 2026-12-22). The older
    one stays because it reads some lines the shell would refuse."""
    return list(_inline_shell_payloads(text, remote))


@functools.lru_cache(maxsize=256)
def _inline_shell_payloads(text: str, remote: bool) -> tuple[str, ...]:
    return tuple(dict.fromkeys(shell_strings(text, remote) + _payloads_by_tokens(text, remote)))


def _payloads_by_tokens(text: str, remote: bool = True) -> list[str]:
    """The code passed to a shell as a string: `bash -c "…"`, `sh -c '…'`,
    `eval …`, `ssh host "…"`.

    The first token of that string **is** command position, and it is the only
    place the position-anchored rules (rm, find -delete, sudo, the database CLIs)
    did not look. The recursion starts only if the interpreter is really
    invoked: in `grep -n "bash -c \\"rm -rf\\""` the command is `grep`, and
    nothing happens — the defence from the false positive of 2026-09-17 stays.

    `remote=False` leaves out what ssh runs on another machine.
    """
    lexer = shlex.shlex(text.replace("\n", " ; "), punctuation_chars=True, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    payloads: list[str] = []
    try:
        tokens = list(lexer)
    except ValueError:
        return payloads

    at_start = True
    index = 0
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if token in SHELL_SEPARATORS:
            at_start = True
            continue
        if not at_start:
            continue
        if ENV_ASSIGNMENT.fullmatch(token) or token in COMMAND_WRAPPERS:
            continue
        if os.path.basename(token) == "timeout":
            index = after_timeout(tokens, index)
            continue
        at_start = False
        name = os.path.basename(token)

        # `bash -c "…"`, also with compound flags (`-lc`, `-ec`).
        if name in SHELL_INTERPRETERS:
            while index < len(tokens) and tokens[index] not in SHELL_SEPARATORS:
                flag = tokens[index]
                index += 1
                if flag.startswith("-") and not flag.startswith("--") and "c" in flag:
                    if index < len(tokens) and tokens[index] not in SHELL_SEPARATORS:
                        payloads.append(tokens[index])
                        index += 1
                    break
                if not flag.startswith("-"):
                    break  # it is the path of a script: check_scripts handles it
        # `eval rm -rf "$X"`: everything that follows is code.
        elif name == "eval":
            rest = []
            while index < len(tokens) and tokens[index] not in SHELL_SEPARATORS:
                rest.append(tokens[index])
                index += 1
            if rest:
                payloads.append(" ".join(rest))
        # `ssh [options] host "…"`: the remote command is everything that follows the host,
        # up to a redirection: in `ssh mac '…; rm -rf $T' 2>&1` the `2>&1` is local, and
        # glued to the remote command it gave rm an operand `2` (2026-12-01).
        elif name == "ssh":
            host_seen = False
            rest = []
            before = len(payloads)
            while index < len(tokens) and tokens[index] not in SHELL_SEPARATORS:
                piece = tokens[index]
                index += 1
                # The shlex tokens have lost their quotes: `'>'` and `>` look the same.
                # So a redirection does not end the collection, it splits it: what
                # follows (`1` of `2>&1`, or `'x; rm -rf ~'` after a quoted `'>'`)
                # is judged as remote code of its own (security review, 2026-12-01).
                if host_seen and (set(piece) <= set("<>&") or (piece.isdigit() and index < len(tokens) and tokens[index][:1] in "<>")):
                    if rest:
                        payloads.append(" ".join(rest))
                    rest = []
                    continue
                if not host_seen:
                    if piece in SSH_VALUE_FLAGS:
                        index += 1
                        continue
                    if piece.startswith("-"):
                        continue
                    host_seen = True
                    continue
                rest.append(piece)
            if rest:
                payloads.append(" ".join(rest))
            if not remote:
                del payloads[before:]
    return payloads


def check_launched_scripts(text: str, config: dict, cwd: str) -> None:
    """The scripts the line launches, also from inside the strings it passes to a shell.

    Until 2026-12-20 only those of the line itself were read: `bash x.sh` asked and
    `bash -c 'bash x.sh'` passed. Not those of `ssh host "…"`: the script is
    on the other machine, and the file with the same name here may be another one.
    A block stops at once, a confirmation waits for the other strings.
    """
    lines, pending = [(text, 0)], None
    while lines:
        line, depth = lines.pop(0)
        try:
            check_scripts(line, config, cwd)
        except Decision as found:
            if found.verdict == "deny":
                raise
            pending = pending or found
        if depth < MAX_DEPTH:
            lines += [(shell_text(p), depth + 1) for p in inline_shell_payloads(line, remote=False)]
    if pending is not None:
        raise pending


def check_inline_shell(text: str, config: dict, cwd: str, depth: int, inherited: bool = False) -> None:
    """Analyses the code passed to a shell as a string, with the same rules.

    Unlike a script in the repo, here `deny` is not downgraded to `ask`:
    the script was written by a human and the human decides, this string was
    written by whoever wrote the command, a moment ago.
    """
    if depth >= MAX_DEPTH:
        return
    # The string runs in a shell that inherits the line's environment: if the line
    # sets TMPDIR or runs a source/eval, `$TMPDIR` in the string is not the harness's.
    # Judged alone, `export TMPDIR=$HOME; bash -c 'rm -rf $TMPDIR/repos'` passed, from
    # 0.11.0 to 0.11.9 (security review of the commit, 2026-12-01). The state goes down
    # as a flag, not as text: an assignment written in front of the string would
    # change what the project's anchored rules (`^…`) match.
    names = TempNames(text, inherited)
    tainted = names.hard or bool(names.opaque)
    verdicts = Verdicts()

    def judge(payload: str) -> None:
        try:
            check_bash(payload, config, cwd, depth + 1, tainted)
        except Decision as found:
            raise Decision(
                found.verdict,
                f"inside a string passed to a shell ({payload[:70]!r}): {found.reason}",
            ) from None

    for payload in inline_shell_payloads(text):
        verdicts.run(judge, payload)
    verdicts.settle()


def shell_text(cmd: str) -> str:
    """The text the built-in rules read: see `check_bash`, which builds it step by step."""
    text = strip_inert_heredocs(strip_data_heredocs(re.sub(r"\\\n", " ", cmd)))
    return quiet_quoted_arguments(backticks_to_substitutions(text))


def check_bash(cmd: str, config: dict, cwd: str = "", depth: int = 0, inherited: bool = False, shell: bool = True) -> None:
    """`shell=False` for the text of a Python, Node or PHP script: the rules look for
    their patterns in it, but its lines are not commands to be rewritten (unwrapped)."""
    verdicts = Verdicts()
    readings = line_readings(cmd)
    for text in readings:
        # The commands are written plainly (unwrapped) in the last reading only, which is
        # the one the shell makes.
        verdicts.run(check_text, strip_data_heredocs(text), config, cwd, depth, inherited, shell and text is readings[-1])
    verdicts.settle()


def line_readings(cmd: str) -> list[str]:
    """`cmd` with every `\\` newline made a space, as the rules always read it, and as the
    shell joins the lines, if it is not the same."""
    simple = re.sub(r"\\\n", " ", cmd)
    if simple == cmd:
        return [cmd]
    exact = joined_lines(cmd)
    return [simple] if exact == simple else [simple, exact]


def check_text(text: str, config: dict, cwd: str, depth: int, inherited: bool, shell: bool) -> None:
    # What the code of a heredoc or of `-c`/`-e` launches is judged first. A block
    # stops there; a confirmation waits for the rules on the line, which may block:
    # `["git", "push", "origin", "--delete", "x"]` asks, and a `git clean -x` after
    # the heredoc must still be denied (2026-12-14: before, the first confirmation
    # answered for the whole line).
    suspended: Decision | None = None
    for check in (check_code_in_heredocs, check_code_inline):
        try:
            check(text, config, cwd, depth)
        except Decision as found:
            if found.verdict == "deny":
                raise
            suspended = suspended or found
    check_shell_line(text, config, cwd, depth, inherited, shell)
    if suspended is not None:
        raise suspended


def check_shell_line(text: str, config: dict, cwd: str, depth: int, inherited: bool, shell: bool) -> None:
    """The rules of check_bash on the line itself, heredoc bodies stripped as each
    rule requires."""
    # The project regexes look at the text without the bodies of the heredocs directed
    # to an interpreter: in there a path is quoted, not run. The built-in rules
    # lose them only if that code cannot reach the shell.
    project_text = strip_commit_messages(strip_interpreter_heredocs(text))
    text = quiet_quoted_arguments(backticks_to_substitutions(strip_inert_heredocs(text)))

    if depth == 0 and matches_any(config["allow_commands"], project_text):
        return

    rules_text = project_rules_text(project_text)
    if (pattern := matches_any(config["deny_commands"], rules_text)):
        deny(f"command forbidden by the project configuration (.guardrail.json, rule {pattern!r}).")

    # The line as it is written, then with its commands written plainly: see unwrapped.
    # The first reading comes first: whatever happens to the second, its blocks hold.
    verdicts = Verdicts()
    verdicts.run(check_built_in_rules, text, config, cwd, depth, inherited)
    if shell and (plain := unwrapped(text)) != text:
        verdicts.run(check_built_in_rules, plain, config, cwd, depth, inherited, False)
    if shell and not Sudo.shows and any(privileged(command.values) for command in shell_commands(text)):
        verdicts.ask(SUDO_ASKS)
    if (pattern := matches_any(config["ask_commands"], rules_text)):
        verdicts.ask(f"command that requires confirmation per the project configuration (rule {pattern!r}).")
    verdicts.settle()


SUDO_ASKS = "sudo: a privileged command. What does it do, and why does it need root? Confirm."
# What only shows the state of the machine: with `sudo` in front too it changes nothing, and
# is not asked about. In the sessions of one machine (2026-12-22) `journalctl`, `nft list`,
# `systemctl status`, `ls` and `sudo -n true` were a good part of what `sudo` asked. None
# of these prints a file: `sudo cat` and `sudo grep` read what only root may, and ask.
#
# These change nothing whatever their options are.
SHOWS_ALWAYS = frozenset({"df", "du", "ls", "stat", "id", "uptime", "free", "lsblk", "whoami", "true"})
# These by their first word, with only these options in front of it: in `docker -l info compose
# up`, `systemctl -o cat start x` the first word that is not an option is the value of one.
SHOWS_BY_WORD = {
    "docker": (frozenset(), frozenset({"ps", "logs", "inspect", "images", "stats", "top", "port", "version", "info"})),
    "systemctl": (
        frozenset({"--no-pager", "-l", "--full", "-a", "--all", "-q", "--quiet", "--plain", "--no-legend", "--user", "--system"}),
        frozenset({"status", "show", "is-active", "is-enabled", "is-failed", "is-system-running", "list-units", "list-timers", "list-unit-files",
                   "list-sockets", "list-dependencies", "list-jobs", "get-default", "cat"}),
    ),
    "nft": (frozenset({"-a", "--handle", "-n", "-nn", "--numeric", "-s", "--stateless", "-j", "--json", "-y", "-t", "--terse"}), frozenset({"list"})),
}
# These by their options: the ones that write a file, delete or close something are not here
# (`journalctl --vacuum-size`, `--cursor-file`, `ss -K`, `ss -D file`, `lsof -D`). The programs
# take a long option cut short too: it is not here either.
SHOWS_BY_OPTION = {
    "journalctl": re.compile(
        r"-[a-zA-Z0-9].*|--(?:unit|user-unit|user|system|lines|follow|no-tail|pager-end|catalog|dmesg|boot|list-boots|priority|facility|since|until"
        r"|output|output-fields|no-pager|reverse|quiet|grep|case-sensitive|identifier|disk-usage|all|full|no-full|merge|utc|no-hostname"
        r"|field|fields|header|cursor|after-cursor|show-cursor|directory|file|machine|namespace|verify|version|help)(?:=.*)?", re.S),
    "ss": re.compile(
        r"-[hHQOnralBoempTisEZzb460tudwxSM]*(?:[NfA].*)?|--(?:numeric|resolve|all|listening|options|extended|memory|processes|threads|info|summary|events"
        r"|ipv4|ipv6|packet|tcp|mptcp|udp|dccp|raw|unix|sctp|vsock|family|query|socket|net|no-header|no-queues|oneline|version|help)(?:=.*)?", re.S),
    "lsof": re.compile(r"\+.*|-(?![^icpudF]*D).*", re.S),  # not `-iUDP`, `-cDbus`: there the D belongs to a value
}
SHOWS_ARGUMENT = re.compile(r"[\w.:-]*")  # of `nft list`: a `;` in it starts another nft command


def only_shows(values: list[str]) -> bool:
    """Does this command, `sudo` included, only show something? Written in the plain way:
    an option of sudo that is not here (`-e` edits, `-s`, `-i`, `-E`), an assignment, a
    program by a path that is not the system's, a word that the shell or `xargs` fills
    in are a no."""
    at = next((n for n, v in enumerate(values) if os.path.basename(v) in PRIVILEGED), None)
    if at is None or plain_command(values)[1] is None or any(os.path.basename(v) == "xargs" for v in values[:at]):
        return False
    rest = values[at + 1:]
    while rest and rest[0].startswith("-"):
        if rest[0] in ("-n", "--non-interactive", "-H", "--set-home"):
            rest = rest[1:]
        elif rest[0] in ("-u", "--user", "-g", "--group"):
            rest = rest[2:]
        else:
            return False
    if not rest or any(c in v for v in rest for c in "$`"):
        return False
    name, args = program_name(rest[0]), rest[1:]
    if name in SHOWS_BY_WORD:
        front, shows = SHOWS_BY_WORD[name]
        while args and args[0] in front:
            args = args[1:]
        if not args or args[0] not in shows:
            return False
        return name != "nft" or all(v in front if v.startswith("-") else SHOWS_ARGUMENT.fullmatch(v) for v in args[1:])
    if name in SHOWS_BY_OPTION:
        options = SHOWS_BY_OPTION[name]
        # `{--rotate,-n1}` is two options for the shell.
        return all("{" not in v and (v[:1] not in ("-", "+") or v == "--" or options.fullmatch(v)) for v in args)
    return name in SHOWS_ALWAYS


def sudo_only_shows(command: str) -> bool:
    """Does the command use `sudo`, and only to show something (only_shows)? A `sudo` the
    reader does not find (in the code of a heredoc, in a variable) makes the count differ
    from the times the text names it: no."""
    command = joined_lines(command)  # `su\` newline `do` is one of them too
    found = 0

    def read(text: str, depth: int) -> bool:
        nonlocal found
        if depth > MAX_DEPTH:
            return False
        for shell_command in shell_commands(shell_text(text)):
            values = shell_command.values
            if privileged(values):
                if not only_shows(values):
                    return False
                found += 1
            inner = plain_command(values)[0]
            if not all(read(string, depth + 1) for string in strings_of(inner, shell_command.here)):
                return False
        return True

    # Not `echo sudo-ok` and `echo 'sudo: yes'`: that is another word, or prose.
    named = len(re.findall(r"\b(?:sudo|doas)\b(?![-:])", command))
    return named > 0 and read(command, 0) and found == named


RESET_HARD = re.compile(r"\bgit\b[^;|]*\breset\s+--hard\b")
BRANCH_DELETE = re.compile(r"\bgit\b[^;|]*\bbranch\b[^;|]*\s-D\b")
GIT_OPTIONS_WITH_VALUE = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"})
# What may stand on the line with one of the two without changing what it loses. These only
# show something, whatever their options are.
ONLY_READ = frozenset({"ls", "cat", "head", "tail", "wc", "echo", "printf", "grep", "pwd", "date", "true", "exit"})
GIT_ONLY_READS = frozenset({"status", "log", "show", "diff", "rev-parse", "rev-list", "merge-base", "ls-files", "ls-tree", "cat-file", "describe",
                            "for-each-ref", "grep", "blame", "shortlog"})
# These may write files, but not the branches.
LEAVE_THE_BRANCHES = frozenset({"ssh", "sleep", "cut", "sort", "tr", "jq"})
GH_ON_THE_REMOTE = frozenset({"pr", "run", "issue", "api", "release", "workflow"})
GH_ON_THE_BRANCHES = re.compile(r"checkout|co|develop|--delete-branch(?:=.*)?|-[a-zA-Z]*d")
# The git commands after which every branch and tag still leads to the commits it led to:
# those that make a new one or move one forward, with only these options. What is not an
# option must be a plain name: `:x` and `+x` of a push or a fetch overwrite and delete.
KEEP_THE_REFS = {
    "add": None, "merge": None,  # whatever their options are
    "branch": frozenset({"--show-current", "-a", "--all", "-r", "-v", "-vv", "--list", "--merged", "--no-merged", "--contains"}),
    "tag": frozenset({"-l", "--list", "--contains"}),
    "switch": frozenset({"-q", "--quiet", "-c", "--create", "--detach"}),
    "checkout": frozenset({"-q", "--quiet", "-b", "--detach"}),
    "push": frozenset({"-q", "--quiet", "-u", "--set-upstream"}),
    "fetch": frozenset({"-q", "--quiet", "--all", "--tags"}),
    "pull": frozenset({"-q", "--quiet", "--ff-only"}),
    "stash": frozenset(),
    "worktree": frozenset({"-q", "--quiet", "-b", "--detach"}),  # not `remove --force`: the changes in it would go too
}
MAX_FOLDERS = 8
BETWEEN_COMMANDS = re.compile(r"[ \t]*(&&|\|\||[;|\n])\s*")
QUIET_REDIRECT = re.compile(r"(?:&|\d)?>>?[ \t]*/dev/null(?![\w/.])|\d?>&\d(?![\w/.])")
# Written as they are: nothing for the shell to fill in.
COMMIT_NAME = re.compile(r"[\w@][\w./@^~{}+-]*")
BRANCH_NAME = re.compile(r"\w[\w./@+=#-]*")


@functools.lru_cache(maxsize=64)
def losing_kinds(text: str) -> frozenset[str]:
    """Is there a `git reset --hard` ("reset") or a `git branch -D` ("branch") among the commands
    of `text`, in any of the ways git takes them? Until 2026-12-28 only the two regexes
    looked, and `git reset -q --hard`, `git branch -Dq x`, `git branch -d -f x` passed."""
    kinds = set()
    for command in shell_commands(text):
        values = plain_command(command.values)[0]
        if not values or os.path.basename(values[0]) != "git":
            continue
        n = 1
        while n < len(values) and values[n].startswith("-"):
            n += 2 if values[n] in GIT_OPTIONS_WITH_VALUE else 1
        name, args = "".join(values[n:n + 1]), values[n + 1:]
        args = args[: args.index("--")] if "--" in args else args
        letters = "".join(arg for arg in args if re.fullmatch(r"-[a-zA-Z]+", arg))
        if name == "reset" and any(re.fullmatch(r"--ha(?:rd?)?", arg) for arg in args):
            kinds.add("reset")
        if name == "branch" and ("D" in letters or ("d" in letters or "--delete" in args) and ("f" in letters or "--force" in args)):
            kinds.add("branch")
    return frozenset(kinds)


class GitCommand(NamedTuple):
    folder: str | None  # of its `-C`
    name: str
    args: list[str]


def git_command(text: str, command: ShellCommand) -> GitCommand | None:
    """`command`, if it is git written in the plain way: a variable in front, a `-c` that
    changes its configuration, another path to it are a no."""
    words = command.words
    if words[0].value != "git":
        return None
    folder, n = None, 1
    while n < len(words) and words[n].value.startswith("-"):
        if words[n].value == "-C" and folder is None and n + 1 < len(words):
            if (folder := written_path(text, words[n + 1])) is None:
                return None
            n += 1
        elif words[n].value != "--no-pager":
            return None
        n += 1
    return GitCommand(folder, words[n].value, [word.value for word in words[n + 1:]]) if n < len(words) else None


def written_path(text: str, word: ShellWord) -> str | None:
    """The path `word` stands for, if the line spells it out."""
    if text.startswith("~/", word.start):
        return os.path.expanduser(word.value) if not re.search(r"[$`*?\[\]{}]", word.value) else None
    return None if not word.value or re.search(r"[$`*?\[\]{}]|^[-~]", word.value) else word.value


def changes_nothing(text: str, command: ShellCommand, kind: str) -> bool:
    """Does `command`, which runs before a `reset --hard` or a `branch -D`, leave as it is
    what that one would lose? For the first the files, the branches and where HEAD is; for the
    second the branches only."""
    written = QUIET_REDIRECT.sub("", text[command.start:command.end])
    if re.search(r"`|\\['\"]", written) or re.search(r"[<>]", re.sub(r"'[^']*'|\"[^\"]*\"", "", written)):
        return False
    name, git = command.words[0].value, git_command(text, command)
    if git is None:
        return name in ONLY_READ or name == "cd" or (kind == "branch" and (name in LEAVE_THE_BRANCHES or name == "gh" and gh_keeps_the_refs(command.values)))
    if kind == "branch":
        # A new commit may be on the very branch that is deleted next, and git was asked before.
        if git.name == "commit" or (git.name == "merge" and "--ff-only" not in git.args):
            return False
        return keeps_the_refs(git) or git.name == "branch" and branches_deleted(git) is not None
    return git_only_reads(git)


def git_only_reads(git: GitCommand) -> bool:
    if git.name in GIT_ONLY_READS:
        return not any(arg.startswith("--ou") for arg in git.args)  # `--output=file`, cut short too
    return (git.name, git.args[:1]) in (("branch", ["--show-current"]), ("worktree", ["list"]), ("stash", ["list"]))


def keeps_the_refs(git: GitCommand) -> bool:
    """After `git`, does every branch and tag still lead to the commits it led to?"""
    if git_only_reads(git):
        return True
    options = [arg for arg in git.args if arg.startswith("-")]
    names = [arg for arg in git.args if not arg.startswith("-")]
    if git.name == "commit":
        return not any(arg.startswith("--am") for arg in options)
    if git.name not in KEEP_THE_REFS:
        return False
    known = KEEP_THE_REFS[git.name]
    if known is None:
        return True
    single = [f"-{letter}" for option in options if re.fullmatch(r"-[a-zA-Z]{2,}", option) and option not in known for letter in option[1:]]
    if not all(option in known for option in [*single, *(o for o in options if not re.fullmatch(r"-[a-zA-Z]{2,}", o))]):
        return False
    if git.name == "pull":  # it may rebase
        return "--ff-only" in options and all(map(BRANCH_NAME.fullmatch, names))
    if git.name == "stash":
        return names[:1] == ["list"]
    if git.name == "worktree":
        return names[:1] in (["list"], ["prune"], ["add"], ["remove"])
    return all(map(BRANCH_NAME.fullmatch, names))


def gh_keeps_the_refs(values: list[str]) -> bool:
    return values[1:2] != [] and values[1] in GH_ON_THE_REMOTE and not any(GH_ON_THE_BRANCHES.fullmatch(v) for v in values[1:])


def takes_nothing_away(text: str, command: ShellCommand) -> bool:
    """Does `command`, which runs after a `reset --hard` or a `branch -D`, leave the branches and
    the tags that hold the commits? Of the programs only git and gh are looked at: any
    other could do as much in the next command."""
    first = next((n for n, word in enumerate(command.words) if word.value not in SHELL_KEYWORDS), len(command.words))
    command = command._replace(words=command.words[first:])
    values = plain_command(command.values)[0] if command.words else []
    program = os.path.basename(values[0]) if values else ""
    if program == "gh":
        return gh_keeps_the_refs(values)
    if program != "git":
        return program != "find" or "git" not in values  # `-exec git …`
    git = git_command(text, command)
    return git is not None and keeps_the_refs(git)


def nothing_taken_away(text: str, depth: int = 0) -> bool:
    """takes_nothing_away for all of `text`, also in the strings it passes to a shell here."""
    text = backticks_to_substitutions(text)
    return all(takes_nothing_away(text, command) for command in shell_commands(text)) and (
        depth >= MAX_DEPTH or all(nothing_taken_away(string, depth + 1) for string in shell_strings(text, remote=False)))


def branches_deleted(git: GitCommand) -> list[str] | None:
    """The names of a `git branch -D` that says nothing else."""
    names = [arg for arg in git.args if arg not in ("-D", "-q", "--quiet")]
    return names if names and "-D" in git.args and all(BRANCH_NAME.fullmatch(name) for name in names) else None


def folders_reached(text: str, before: list[ShellCommand], between: list[str], cwd: str) -> set[str] | None:
    """The folders the line may be in after the commands `before`, each with what stands in
    front of it in `between`; the last one there is what stands after them. More than one
    if a `cd` may not have run."""
    folders = {cwd}
    for n, command in enumerate(before):
        if command.words[0].value != "cd":
            continue
        target = written_path(text, command.words[1]) if len(command.words) == 2 else None
        if target is None or "|" in (between[n], between[n + 1]):  # in a pipe it moves a subshell
            return None
        moved = {os.path.normpath(os.path.join(folder, target)) for folder in folders}
        runs = between[n] in ("", ";", "\n") and all(map(os.path.isdir, moved))
        needed = between[n] != "||" and set(between[n + 1:]) <= {"&&", "|"}  # without it, nothing after it runs
        folders = moved if runs or needed else folders | moved
        if len(folders) > MAX_FOLDERS:
            return None
    return folders


def git_losses(command: str, cwd: str) -> dict[str, str]:
    """What the `git reset --hard` or the `git branch -D` of `command` would lose (GitLoss).

    Git is asked before the line runs, so the answer holds only if nothing on the line
    changes it: the commands in front must be among those that do not (changes_nothing), one
    after the other, outside loops, functions and parentheses, and the git commands that
    follow must not take away the branch that holds the commits (nothing_taken_away). The
    repository must be the project's: elsewhere rule 5 wants the question. In every other
    case nothing is said, and the question is asked."""
    if not cwd or ("--hard" not in command and "-D" not in command):
        return {}
    text = joined_lines(command)
    if len(kinds := losing_kinds(text)) != 1:
        return {}
    kind = next(iter(kinds))
    commands = sorted(shell_commands(text), key=lambda c: c.start)
    ours = []
    for n, found in enumerate(commands):
        git = git_command(text, found)
        if git is not None and (git.name == "reset" and "--hard" in git.args if kind == "reset" else git.name == "branch" and "-D" in git.args):
            ours.append((n, git))
    # As many as the text names: one that is not read here (in code, in a string) is a no.
    named = len(re.findall(r"(?<![\w-])--hard\b" if kind == "reset" else r"(?<!\S)-D\b", text))
    if not ours or named != len(ours):
        return {}
    last = ours[-1][0]
    if not all(changes_nothing(text, c, kind) for c in commands[:last]) or not nothing_taken_away(text[commands[last].end:]):
        return {}
    # The commands inside a `$(…)` run too, but move nobody and separate nothing.
    line: list[ShellCommand] = []
    for found in commands[: last + 1]:
        if not line or found.start >= line[-1].end:
            line.append(found)
    if line[-1] is not commands[last] or text[: line[0].start].strip():
        return {}
    between = [""]
    for one, other in zip(line, line[1:]):
        if (separator := BETWEEN_COMMANDS.fullmatch(text, one.end, other.start)) is None:
            return {}
        between.append(separator[1])
    acting = 0  # in a pipe the commands run together: no more than one may act on the repository
    for separator, found in zip(between, line):
        git = git_command(text, found)
        acting = acting * (separator == "|") + (found.words[0].value in ("git", "gh") and not (git and git_only_reads(git)))
        if acting > 1:
            return {}
    # What runs together with it, in the background or down a pipe, must not touch the repository.
    end = line[-1].end
    if re.match(r"\s*&(?!&)", text[end:]):
        return {}
    for found in commands[last + 1:]:
        if found.start >= end:
            if not re.fullmatch(r"\s*\|&?\s*", text[end:found.start]):
                break
            if found.words[0].value == "git" or not changes_nothing(text, found, "branch"):
                return {}
            end = found.end

    names: list[str] = []
    places: set[str] = set()
    for n, git in ours:
        at = line.index(commands[n]) if commands[n] in line else None
        folders = folders_reached(text, line[:at], between[: at + 1], cwd) if at is not None else None
        if folders is None:
            return {}
        places |= {os.path.join(folder, git.folder or "") for folder in folders}
        if kind == "branch":
            if (deleted := branches_deleted(git)) is None:
                return {}
            names += deleted
    project = git_root(Path(cwd).resolve())
    repository = project and repository_of(project)
    for place in places:
        other = git_root(Path(place).resolve())
        if repository is None or other is None or repository_of(other) != repository:
            return {}
    fetches = any(word.value in ("fetch", "pull", "push") for c in commands for word in c.words)
    if kind == "branch":
        losses = [git_loss.lost_by_branch_delete(place, names, fetches) for place in places]
    else:
        args = [arg for arg in ours[0][1].args if arg not in ("--hard", "-q", "--quiet")]
        if len(args) > 1 or not all(COMMIT_NAME.fullmatch(arg) for arg in args):
            return {}
        losses = [git_loss.lost_by_reset(place, *(args or ["HEAD"]), fetches) for place in places]
    return {kind: next(filter(None, losses), "")}


def check_built_in_rules(text: str, config: dict, cwd: str, depth: int, inherited: bool, scripts: bool = True) -> None:
    """The rules that do not come from the project, on one reading of the line."""
    verdicts = Verdicts()
    run, ask = verdicts.run, verdicts.ask

    def ask_if_it_loses(kind: str, reason: str) -> None:
        loss = GitLoss.found.get(kind) if depth == 0 else None
        if loss == "":
            GitLoss.spared = True
        else:
            ask(f"{reason} Here it would lose {loss}. Confirm?" if loss else f"{reason} Confirm?")

    run(check_inline_shell, text, config, cwd, depth, inherited)
    # What check_inline_shell has just judged is not judged again from outside;
    # beyond MAX_DEPTH it judged nothing, and everything is read from here.
    run(check_rm, text, checked_payload_spans(text) if depth < MAX_DEPTH else None, inherited)
    run(check_secret_reads, text)
    run(check_protected_writes, text, cwd, depth == 0)

    # System destruction or supply chain
    if re.search(r"\bsudo\s+rm\b", text):
        deny("sudo rm: privileged deletions do not go through the agent.")
    if re.search(r"\b(mkfs(\.\w+)?|dd\s+[^|;]*of=/dev/|wsl(\.exe)?\s+--unregister)\b", text):
        deny("command that destroys a filesystem or a distro.")
    if re.search(r"\bchmod\s+(-R\s+)?[0-7]*777\b", text):
        deny("chmod 777: permissions open to everyone, never.")
    if re.search(r"\b(chmod|chown|chgrp)\s+(?:-[a-zA-Z]*R[a-zA-Z]*\s+|--recursive\s+)[^;|]*\s(?:~|\$HOME|/home/[\w.-]+|/)/?(?:\s|$)", text):
        deny("recursive chmod/chown on the home or on the root: makes the user's environment unusable.")
    if re.search(r"\b(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", text):
        deny("curl|sh: running code downloaded on the fly. Download the file, read it, then run it.")
    if any(piped_code(text, m, cwd) for m in BUILT_CODE_TO_SHELL.finditer(text)):
        deny("code decoded or built on the fly and passed to sh: unreadable for whoever checks. Write it to a file, then run it.")

    # The rules that follow are regexes on the text: they apply only if the program
    # appears as a word, not inside the pattern of a grep. `mirror` is an lftp
    # command and lives inside the `-e` string: the word lftp counts.
    words = shell_words(text)

    # Deploy with deletion on the target
    if "lftp" in words and re.search(r"\bmirror\b[^;|]*--delete\b", text) and not re.search(r"\bmirror\b[^;|]*--dry-run\b", text):
        deny("lftp mirror --delete without --dry-run: deletes on the remote server everything missing locally. (guardrail: deploy-infrastructure.md)")
    if rsync_that_deletes(text):
        deny("rsync --delete without --dry-run / -n: deletes on the target. First the dry-run, then the user decides.")

    # Git
    if "git" in words:
        if re.search(r"\bgit\b[^;|]*\bpush\b[^;|]*(\s--force(?!-with-lease)\b|\s-f\b|\s\+\S+)", text):
            deny("git push --force: rewrites shared history. Never. If needed, --force-with-lease on a personal branch, with confirmation.")
        if re.search(r"\bgit\b[^;|]*\bpush\b[^;|]*--force-with-lease", text):
            ask("git push --force-with-lease: acceptable only on a personal branch. Confirm?")
        if re.search(r"\bgit\b[^;|]*\bpush\b[^;|]*(\s--delete\b|\s-d\b|\s:\S)", text):
            ask("git push --delete: deletes a branch or a tag on the remote, for everyone. Confirm?")
        if re.search(r"\bgit\b[^;|]*\bclean\b[^;|]*\s-[a-zA-Z]*[xX]", text):
            deny("git clean -x/-X: also deletes ignored files, that is .env and the local credentials.")
        if re.search(r"\bgit\b[^;|]*\bclean\b[^;|]*\s-[a-zA-Z]*f", text):
            ask("git clean -f: deletes untracked files, not recoverable. Confirm?")
        if RESET_HARD.search(text) or "reset" in losing_kinds(text):
            ask_if_it_loses("reset", "git reset --hard: discards uncommitted changes.")
        if re.search(r"\bgit\b[^;|]*\b(checkout|restore)\s+(--\s+)?\.(\s|$)", text):
            ask("git checkout/restore .: discards all local changes. Confirm?")
        if BRANCH_DELETE.search(text) or "branch" in losing_kinds(text):
            ask_if_it_loses("branch", "git branch -D: deletes a branch even if it has not been merged.")
        if re.search(r"\bgit\b[^;|]*\bstash\s+(drop|clear)\b", text):
            ask("git stash drop/clear: stashed work that disappears. Confirm?")

    # Laravel: commands that destroy the schema
    if re.search(r"\bartisan\s+(migrate:fresh|db:wipe|migrate:reset)\b", text):
        deny("artisan migrate:fresh / db:wipe / migrate:reset: drop the tables, including those the migrations do not recreate. Only by hand, on a throwaway DB. (guardrail: database.md)")
    if re.search(r"\bartisan\s+migrate:rollback\b", text):
        ask("artisan migrate:rollback: undoes migrations already applied. On which DB? Confirm.")
    if re.search(r"\bartisan\s+db:seed\b[^;|]*RolePermissionSeeder", text):
        ask("RolePermissionSeeder overwrites the manual assignments of roles and permissions. Confirm that it is NOT a DB with real data.")

    # Docker: volumes = databases; the home mounted in a container = no rule
    if re.search(r"\bdocker\s+(system\s+prune|volume\s+(rm|prune)|compose\s+down\b[^;|]*(-v\b|--volumes))", text):
        ask("Docker: this operation deletes volumes, that is local databases. Confirm?")
    if re.search(r"\bdocker\b[^;|]*\s(?:-v|--volume)[\s=]+[\"']?(?:~|\$HOME|/home/[\w.-]+|/)/?:", text) or re.search(
        r"\bdocker\b[^;|]*--mount[^;|]*\bsource=[\"']?(?:~|\$HOME|/home/[\w.-]+|/)/?[,\"'\s]", text
    ):
        ask("docker with the home or the root mounted in the container: from inside, no rule applies any more. Mount a project directory. Confirm?")

    # SQL from the command line
    run(check_sql_cli, text, config)

    # Invoked scripts: they are read and scanned with the same rules
    if depth == 0 and scripts:
        run(check_launched_scripts, text, config, cwd)

    # Rule 5 for deletions. Here, after every block: a confirmation raised earlier
    # would answer for the whole command.
    if depth == 0:
        run(check_rm_outside_project, text, cwd)

    # Privileges: never silently
    # `(sudo, by hand)` and `sudo = "…"` in the text of a program are prose and a variable.
    if not Sudo.shows and re.search(r"(?:^|[;&|(]\s*|\s-(?:exec|ok)(?:dir)?\s+)sudo\b(?!\s*[,=+)])", text):
        ask(SUDO_ASKS)
    verdicts.settle()


BUILT_CODE_TO_SHELL = re.compile(
    r"\b(?:base64|openssl|echo|printf|xxd)\b[^|;]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b(?P<rest>[^|;&\n]*)"
)


def piped_code(text: str, m: re.Match, cwd: str) -> bool:
    """`m` is `printf … | bash …`: is stdin the code? The script path is read from
    the directory the line's `cd`s lead to, and a script whose name appears before
    the pipe (written, copied or linked by the same line) counts as code."""
    rest = m.group("rest")
    try:
        script = next((w for w in shlex.split(rest) if not w.startswith(("-", "+"))), None)
    except ValueError:
        return True
    if script and os.path.basename(script) in text[: m.start("rest")]:
        return True
    names = TempNames(text)
    where = directory_at(text, m.start("rest"), cwd, names.aliases_at(m.start("rest")))
    if where is not None and where.startswith(SOME_TEMP_FOLDER):
        where = None  # a temporary folder the line does not spell out: unknown
    return stdin_is_code(rest, where)


SHELL_OPTIONS_WITH_ARGUMENT = frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"})


def stdin_is_code(rest: str, cwd: str | None = "") -> bool:
    """After `… | bash`, is what arrives on stdin the code bash runs?

    Yes with no operand (`| bash`, `| bash -x`), with `-s` and with `-` (`| bash -s
    arg`). No when the first operand is a script (`| bash leggi.sh`): the script is
    the code, and it is read and scanned like any other; stdin is its data, as in
    `printf 'ls -la www\n' | bash leggi.sh`, an sftp batch denied six times on
    2026-11-25. With `-c` the code is the string, which check_inline_shell reads.
    A line that cannot be read counts as code. With `-c` stdin is still at the
    string's disposal (`eval "$(cat)"`, `source /dev/stdin`): code.

    The script must be a file, not stdin under another name: `| bash /dev/stdin`,
    `/dev/fd/0`, `/proc/self/fd/0`, a link that leads there, or a path the line
    does not spell out (`| bash $S`, `| bash <(…)`) all count as code (automated
    security review, 2026-12-01). A literal path elsewhere is either a file,
    which check_scripts reads, or nothing, and then bash runs nothing."""
    try:
        words = shlex.split(rest)
    except ValueError:
        return True
    skip = False
    for word in words:
        if skip:
            skip = False
            continue
        if word == "-" or word == "--":
            return True
        if word in SHELL_OPTIONS_WITH_ARGUMENT:
            skip = True  # `-o pipefail`, `+O extglob`, `--rcfile x`: the next word is not the script
            continue
        if word.startswith(("-", "+")):
            if not word.startswith("--") and "s" in word[1:]:
                return True
            if not word.startswith("--") and "c" in word[1:]:
                return True  # `| bash -c 'eval "$(cat)"'` runs stdin all the same
            continue
        return not literal_script_path(word, cwd)
    return True


def literal_script_path(word: str, cwd: str | None) -> bool:
    """`word` names, by a literal path, a regular file that exists now and does not
    lead to a device or to a process's descriptors. A file the line is about to
    create or link (`ln -s /dev/stdin x.sh; … | bash x.sh`) does not exist yet;
    one it replaces is named earlier on the line, and piped_code catches that."""
    if cwd is None or re.search(r"[$`<>(){}*?\[\]]", word):
        return False
    path = os.path.expanduser(word)
    if not os.path.isabs(path):
        path = os.path.join(cwd, path)
    real = os.path.realpath(path)
    for candidate in (os.path.normpath(path), real):
        if candidate == "/dev" or candidate.startswith(("/dev/", "/proc/")):
            return False
    return os.path.isfile(real)


RSYNC = re.compile(r"(?:[\w./~-]*/)?rsync")
DRY_RUN_SHORT = re.compile(r"-[a-zA-Z]*n[a-zA-Z]*")


def rsync_that_deletes(text: str) -> bool:
    """rsync *executed* with --delete and without dry-run.

    `--delete` counts only as an option of an rsync in the same segment, token by
    token: in `sed -i 's/rsync -a --delete-after /rsync -a /' x; grep rsync x`
    rsync is a word of the command and --delete appears in the text, but both
    sit inside the sed pattern, which was removing that --delete. False
    positive of 2026-10-03. `timeout 60 rsync …` and `find … -exec rsync …` are still
    caught: rsync is a token of the segment even if it is not the first.
    """
    for segment in shell_segments(text):
        tokens = shell_tokens(segment)
        for index, token in enumerate(tokens):
            if not RSYNC.fullmatch(token):
                continue
            options = tokens[index + 1:]
            deletes = any(o.startswith("--delete") or o == "--del" for o in options)
            dry_run = any(o == "--dry-run" or DRY_RUN_SHORT.fullmatch(o) for o in options)
            if deletes and not dry_run:
                return True
    return False


SQL_CLI_NAMES = frozenset(
    {"psql", "mysql", "mariadb", "sqlcmd", "pg_restore", "dropdb", "createdb", "mongosh", "redis-cli"}
)
# Tokens that stand before the real command without being it.
COMMAND_WRAPPERS = frozenset({"sudo", "env", "command", "exec", "time", "nohup", "xargs", "then", "do", "else", "!"})
# Separators after which a command starts again.
SHELL_SEPARATORS = frozenset({";", "|", "||", "&", "&&", "(", ")", "{", "}", "&|"})
ENV_ASSIGNMENT = re.compile(r"\w+=.*", re.S)


def invoked_commands(text: str) -> frozenset[str]:
    """The commands the text *runs*, not those it names.

    `grep -n "dropdb" hooks/guard.py` deletes no database, and neither does a
    line of code that contains that word inside a string: the name sits
    in argument position, not in command position. Looking for it as text is the
    false positive of 2026-09-17, and blocks precisely whoever is diagnosing the guard.

    A newline counts as `;`, because every line starts again with a command;
    it must be replaced first, though, not line by line: a string spanning
    several lines would leave every line with unpaired quotes.

    posix=True: `\\"` is an escape, as in the real shell. Without it, an escaped
    quote inside an argument restarts the read in the middle of a string, and a
    name quoted in there looks like a command.

    If the quotes do not balance it falls back to the textual behaviour of before
    — all the words — which errs on the side of caution.
    """
    lexer = shlex.shlex(text.replace("\n", " ; "), punctuation_chars=True, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    names: set[str] = set()
    at_start = True
    skip_next = False
    in_timeout = False
    try:
        for token in lexer:
            if skip_next:  # the target of a redirection is not a command
                skip_next = False
                continue
            if token and set(token) <= {"<", ">"}:
                skip_next = True
                continue
            if token in SHELL_SEPARATORS:
                at_start = True
                in_timeout = False
                continue
            if not at_start:
                continue
            # `timeout -k 5 60 psql …`: options and duration are not the command.
            if in_timeout:
                if token in TIMEOUT_VALUE_FLAGS:
                    skip_next = True
                    continue
                if token.startswith("-"):
                    continue
                in_timeout = False
                if DURATION.fullmatch(token):
                    continue
            if os.path.basename(token) == "timeout":
                in_timeout = True
                continue
            if ENV_ASSIGNMENT.fullmatch(token):  # PGPASSWORD=x psql ...
                continue
            if token in COMMAND_WRAPPERS or token.startswith("-"):
                continue
            names.add(os.path.basename(token))
            at_start = False
    except ValueError:
        return frozenset(re.findall(r"[\w.-]+", text))
    return frozenset(names)


def shell_words(text: str) -> frozenset[str]:
    """The words the text contains *as words*, in any position.

    Broader than `invoked_commands`: `timeout 60 rsync …` and `find … -exec rsync …`
    run rsync without putting it at the head of the command, and here they count.
    Narrower than the raw text: in `grep -rlE "rsync.*--delete" scripts/` the word
    rsync is not there, there is the pattern `rsync.*--delete`, which syncs nothing.
    It is the false positive of 2026-09-23, during /guardrail:setup.

    A command substitution (`$(…)`, backtick) runs even inside double quotes,
    and unpaired quotes cannot be read: in those cases it falls back to all the
    words of the text, which errs on the side of caution.
    """
    if "$(" in text or "`" in text:
        return frozenset(re.findall(r"[\w.-]+", text))
    lexer = shlex.shlex(text.replace("\n", " ; "), punctuation_chars=True, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        return frozenset(os.path.basename(token) for token in lexer)
    except ValueError:
        return frozenset(re.findall(r"[\w.-]+", text))


# The target of a connection, and only that. It serves to tell apart
# `pg_dump -h prod | psql -h localhost` (a clone towards a sandbox: legitimate,
# see database.md) from `psql -h prod -f dump.sql` (a dump going back into
# production): looking for "prod" in the whole command the two are identical.
CONN_FLAGS = frozenset({"-h", "--host", "-d", "--dbname", "--database", "-U", "--username", "--service"})
# Flags that carry any value: that value is not a target.
OTHER_VALUE_FLAGS = frozenset(
    {"-c", "--command", "-f", "--file", "-o", "--output", "-p", "--port", "-P", "-v", "--set",
     "--variable", "-e", "--execute", "-L", "--log-file", "-j", "-T", "-F", "-n"}
)
CONN_ENV = re.compile(
    r"(?:PG(?:HOST|HOSTADDR|DATABASE|SERVICE)|MYSQL_(?:HOST|DATABASE)|DATABASE_URL|DB_(?:HOST|NAME|DATABASE))"
    r"=(?P<value>.*)",
    re.I | re.S,
)
CONN_URI = re.compile(r"(?:postgres(?:ql)?|mysql|mariadb)://", re.I)
LOOKS_LIKE_FILE = re.compile(r"[/\\]|\.\w+$")
# Commands that can appear in the same chain without being a target.
DUMP_COMMANDS = frozenset({"pg_dump", "pg_dumpall", "mysqldump", "cat", "zcat", "gunzip", "gzip", "sudo", "env"})


def connection_targets(segment: str) -> str:
    """The parts of a command that say *which database* it points to: host, database
    name, connection URI, environment variables.

    File names are deliberately left out: a dump is often called
    `dump_production.sql`, and a file name is not a target.
    """
    targets: list[str] = []
    pending_conn = False
    skip_value = False
    for token in shell_tokens(segment):
        if pending_conn:
            targets.append(token)
            pending_conn = False
            continue
        if skip_value:
            skip_value = False
            continue
        flag, separator, inline = token.partition("=")
        if flag in CONN_FLAGS:
            if separator:
                targets.append(inline)
            else:
                pending_conn = True
        elif flag in OTHER_VALUE_FLAGS:
            skip_value = not separator
        elif (match := CONN_ENV.fullmatch(token)):
            targets.append(match.group("value"))
        elif CONN_URI.match(token):
            targets.append(token)
        elif token.startswith("-"):
            continue
        elif not LOOKS_LIKE_FILE.search(token) and os.path.basename(token) not in SQL_CLI_NAMES | DUMP_COMMANDS:
            targets.append(token)  # the database name, positional
    return " ".join(targets)


RESTORE_CLI = re.compile(r"\b(?:psql|mysql|mariadb)\b")
# A file or a pipe as input: the SQL is carried by the file, not by the command.
FILE_INPUT = re.compile(r"(?:^|\s)(?:-f|--file)[=\s]|(?<!<)<(?![<(])")
PG_RESTORE_TARGET = re.compile(r"(?:^|\s)(?:-d|--dbname)[=\s]")


def pipeline_segments(text: str) -> list[tuple[str, bool]]:
    """Every command of the line, and whether it receives stdin from a pipe."""
    parts = re.split(r"(\|\||&&|[;\n|])", text)
    segments: list[tuple[str, bool]] = []
    from_pipe = False
    for index in range(0, len(parts), 2):
        if parts[index].strip():
            segments.append((parts[index], from_pipe))
        separator = parts[index + 1] if index + 1 < len(parts) else ""
        from_pipe = separator == "|"
    return segments


def check_restore_into_prod(text: str, config: dict) -> None:
    """A dump going back into production contains no SQL verbs: the file carries them.

    It is the reverse direction of the production → local sandbox clone, and it is the
    only way that clone can do harm: `psql -h prod -f dump.sql` rewrites the
    database without a single word of SQL appearing in the command.
    """
    for segment, from_pipe in pipeline_segments(text):
        if RESTORE_CLI.search(segment):
            fed = from_pipe or FILE_INPUT.search(segment) is not None
        elif re.search(r"\bpg_restore\b", segment):
            fed = PG_RESTORE_TARGET.search(segment) is not None
        else:
            continue
        if not fed:
            continue
        if (pattern := matches_any(config["prod_patterns"], connection_targets(segment))):
            deny(
                "a dump going back into PRODUCTION: the input file (or pipe) runs SQL that is not "
                f"visible in the command, and the target is production (rule {pattern!r}). The clone goes in "
                "one direction only, production → local. (guardrail: database.md)"
            )


def check_sql_cli(text: str, config: dict) -> None:
    invoked = invoked_commands(text)
    if not invoked & SQL_CLI_NAMES:
        return
    is_prod = matches_any(config["prod_patterns"], text) is not None

    check_restore_into_prod(text, config)

    if "dropdb" in invoked:
        deny("dropdb: deletes a whole database.") if is_prod else ask("dropdb on a non-production DB: confirm?")
    if "pg_restore" in invoked and re.search(r"\bpg_restore\b[^;|]*(--clean|-c\b)", text) and is_prod:
        deny("pg_restore --clean towards production: drops the objects before recreating them.")
    if "redis-cli" in invoked and re.search(r"\bredis-cli\b[^;|]*\b(FLUSHALL|FLUSHDB)\b", text, re.I):
        deny("FLUSHALL/FLUSHDB: empties Redis, hence cache, queues and sessions.")

    if WRITE_SQL.search(text):
        if is_prod:
            deny("write SQL towards a PRODUCTION database. Production is read only; every change goes through a migration in the repo or a human operator. (guardrail: database.md)")
        check_unbounded_writes(text)


def check_unbounded_writes(sql: str) -> None:
    if re.search(r"\bDROP\s+(DATABASE|SCHEMA)\b", sql, re.I):
        deny("DROP DATABASE/SCHEMA: never from the agent, on any environment.")
    if re.search(r"\bTRUNCATE\b", sql, re.I):
        deny("TRUNCATE: empties a table with no possibility of logical rollback. If needed, a human does it.")
    for statement in re.split(r";", sql):
        if re.search(r"\bDELETE\s+FROM\s+[\w\".]+", statement, re.I) and not re.search(r"\bWHERE\b", statement, re.I):
            deny("DELETE without WHERE: deletes the whole table. Add a tight predicate.")
        if re.search(r"\bUPDATE\s+[\w\".]+\s+SET\b", statement, re.I) and not re.search(r"\bWHERE\b", statement, re.I):
            deny("UPDATE without WHERE: rewrites the whole table. Add a tight predicate.")


# ---------------------------------------------------------------------------
# MCP: SQL servers, and all the others
# ---------------------------------------------------------------------------

MCP_TOOL = re.compile(r"^mcp__(?P<server>[^_].*?)__(?P<tool>[^_].*)$")
MCP_READ_TOOL = re.compile(r"^(get|list|read|show|describe|search|find|fetch|lookup|check|view|status|info|explain|count|export|browse|preview|query|resolve)(?=$|[_\-\s])", re.I)
# tool_input keys that describe the operation (Azure MCP: "command",
# GitHub MCP: "method"/"state"). The rest of the input is parameters, not intentions.
MCP_OP_KEYS = ("command", "operation", "action", "method", "op", "intent", "state", "mode", "verb")
MCP_DESTRUCTIVE = re.compile(
    r"\b(delete|remove|purge|destroy|drop|wipe|truncate|prune|reset|unregister|deallocate|revoke|force|closed?|dismiss|archive)\b",
    re.I,
)
MCP_MUTATING = re.compile(
    r"\b(create|update|set|write|put|patch|push|deploy|scale|restart|start|stop|merge|upload|import|restore|rotate"
    r"|assign|grant|enable|disable|apply|edit|rename|move|tag|publish|submit|send|post|add|invite|approve|reopen)\b",
    re.I,
)


# Documentation tools (context7: query-docs, resolve-library-id): their
# `query` is a natural-language question, and "with line and column" is not
# a CTE. Classifying it as SQL gave "not classifiable" (2026-10-01/04).
# They remain subject to the generic MCP tool rules below.
MCP_DOCS_TOOL = re.compile(r"(?:^|[_-])(?:docs?|documentation|librar(?:y|ies))(?:$|[_-])", re.I)
# Closing the test browser or one of its tabs deletes nothing: Playwright
# (browser_close, browser_tabs with action=close), Chrome DevTools (close_page).
MCP_BROWSER_CLOSE = re.compile(r"\b(?:browser|page|tabs?)\s+close\b|\bclose\s+(?:browser|page|tabs?)\b", re.I)


def extract_sql(tool_input: dict) -> str:
    for key in ("sql", "query", "statement", "command", "text"):
        value = tool_input.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return ""


def mcp_operation_text(tool: str, tool_input: dict) -> str:
    parts = [tool.replace("_", " ").replace("-", " ")]
    for key in MCP_OP_KEYS:
        value = tool_input.get(key)
        if isinstance(value, str):
            parts.append(value)
    return " ".join(parts)


# Fields in which a server of `prose_mcp_servers` receives the text to write.
MCP_CONTENT_KEYS = frozenset(
    ("content", "body", "text", "markdown", "message", "description", "comment", "title", "intent", "summary", "notes")
)


def mcp_target_text(tool_input: dict, prose: bool = False) -> str:
    """The MCP parameters as text, to recognize a production target.

    By default everything counts: a `body` can carry the target in any form
    (JSON, JSON5, form-encoded, text), and trying to parse it opens the door to
    the differences between our parser and the server's. Only for a server that
    writes text, declared in `prose_mcp_servers`, the strings of the content
    fields do not count: on 2026-10-05 a document that talked about production
    was blocked as a change to production. Identifiers still count.
    No recursion: a deeply nested input would make the check fail, and an
    internal error lets the tool through.
    """
    parts: list[str] = []
    stack: list[tuple[str, object]] = [("", tool_input)]
    while stack:
        key, value = stack.pop()
        if isinstance(value, dict):
            for k, v in value.items():
                parts.append(str(k))
                stack.append((str(k), v))
        elif isinstance(value, list):
            stack.extend((key, v) for v in value)
        elif prose and isinstance(value, str) and key.lower() in MCP_CONTENT_KEYS:
            continue
        elif value is not None:
            parts.append(str(value))
    return " ".join(parts)


def check_mcp(tool_name: str, tool_input: dict, config: dict) -> None:
    match = MCP_TOOL.match(tool_name)
    if not match:
        return
    server, tool = match.group("server"), match.group("tool")
    is_prod = server in config["prod_mcp_servers"] or matches_any(config["prod_patterns"], server) is not None
    is_shared = server in config["ask_mcp_servers"]

    sql = extract_sql(tool_input)
    # The classification tells the three possible answers apart, and the only one
    # that authorizes is "read": a read-only query stays allowed everywhere,
    # production included, even when a compared value contains a write verb.
    # Everything else is shown to whoever has to decide.
    if (
        sql
        and re.search(r"(query|sql|execute|run|statement)", tool, re.I)
        and not MCP_DOCS_TOOL.search(tool)
        and SQL_KEYWORD.search(sql)
    ):
        verdict = classify_sql(sql)
        if verdict == "read":
            return
        text = exposed_query(sql)
        if verdict == "uncertain":
            why = (
                "I cannot tell whether it reads or writes: it contains a comment, a dollar-quote, an "
                "unclosed literal or a statement that cannot be classified (CALL, DO, COPY…), and there the "
                "boundary between code and data cannot be read with certainty"
            )
            # The function says it better than the list of reasons that do not apply:
            # 2026-12-01, `SELECT pg_cancel_backend(1137978)` on production was told to
            # remove comments and dollar-quotes it did not have.
            skeleton, reliable = normalized_sql(sql)
            unsafe = SQL_UNSAFE_FUNC.search(skeleton) if reliable else None
            if unsafe:
                why = (
                    f"it calls {unsafe.group(1)}(), which inside a SELECT acts on the server: it ends "
                    "sessions, runs SQL elsewhere, touches files or advances sequences"
                )
            if is_prod and unsafe:
                deny(
                    f"query with a side effect on the MCP server {server!r}, which is PRODUCTION — {why}.\n"
                    f"This would have been run:\n    {text}\n"
                    "In production the agent only reads: an operator runs it. (guardrail: database.md)"
                )
            if is_prod:
                deny(
                    f"unclassifiable query on the MCP server {server!r}, which is PRODUCTION — {why}.\n"
                    f"This would have been run:\n    {text}\n"
                    "Rewrite it without comments or dollar-quotes and with the literals closed, so I can "
                    "recognize it as a read; if it really has to write, an operator runs it. "
                    "(guardrail: database.md)"
                )
            ask(
                f"unclassifiable query on the MCP server {server!r} — {why}.\n"
                f"This is about to be run:\n    {text}\nConfirm?"
            )
        if is_prod:
            deny(
                f"SQL write on the MCP server {server!r}, which is PRODUCTION. In production the agent "
                f"only reads; changes go through a migration in the repo or an operator.\n"
                f"This would have been run:\n    {text}\n(guardrail: database.md)"
            )
        check_unbounded_writes(normalized_sql(sql)[0])
        if is_shared:
            ask(
                f"SQL write on the MCP server {server!r}, shared with other people.\n"
                f"This is about to be run:\n    {text}\nConfirm?"
            )
        return

    # Every other server: Azure, GitHub, filesystem, ... The intention sits in the
    # tool name and in the fields describing the operation; the parameters say
    # whether the target is production.
    if MCP_READ_TOOL.match(tool):
        return
    operation = MCP_BROWSER_CLOSE.sub(" ", mcp_operation_text(tool, tool_input))
    prose = server in config["prose_mcp_servers"]
    targets_prod = is_prod or matches_any(config["prod_patterns"], mcp_target_text(tool_input, prose)) is not None

    if MCP_DESTRUCTIVE.search(operation):
        if targets_prod:
            deny(f"destructive operation via MCP {server!r} ({operation.strip()}) on a PRODUCTION target. Never from the agent.")
        ask(f"destructive operation via MCP {server!r}: {operation.strip()}. What disappears, and can it be recreated? Confirm.")
    if MCP_MUTATING.search(operation):
        if targets_prod:
            deny(f"change via MCP {server!r} ({operation.strip()}) on a PRODUCTION target. Production is read only; changes go through a deploy or a human operator.")
        if is_shared:
            ask(f"change via MCP {server!r} ({operation.strip()}) on a shared service. Confirm?")


# ---------------------------------------------------------------------------
# Read / Write / Edit
# ---------------------------------------------------------------------------

SECRET_NAME = re.compile(
    r"^(\.env(\..+)?|\.secrets|.*\.pem|.*\.key|.*\.p12|.*\.pfx|id_(rsa|ed25519|ecdsa|dsa)(\.pub)?|\.netrc|\.pgpass|\.my\.cnf"
    r"|\.htpasswd|\.claude\.json|\.credentials\.json|credentials\.json|\.git-credentials|\.npmrc|\.pypirc)$"
)
SECRET_TEMPLATE = re.compile(r"\.(example|sample|template|dist)$")
SECRET_DIRS = {".ssh", ".aws", ".azure", ".kube", ".gnupg"}
SECRET_TAILS = ((".docker", "config.json"), ("gh", "hosts.yml"))

# Under ~/.claude: what governs the agent's behaviour. The rest
# (projects/, todos/, debug/...) is Claude Code's internal state and is not touched here.
CLAUDE_HOME_GOVERNANCE = {"settings.json", "settings.local.json", "CLAUDE.md", "keybindings.json"}
CLAUDE_HOME_GOVERNANCE_DIRS = {"commands", "skills", "agents", "rules", "output-styles"}
CLAUDE_HOME_CODE_DIRS = {"plugins", "hooks", "guardrail.approvals"}  # the last one: hooks/approvals.py


def target_path(tool_input: dict) -> Path | None:
    raw = tool_input.get("file_path") or tool_input.get("path") or tool_input.get("notebook_path")
    if not isinstance(raw, str) or not raw:
        return None
    return Path(os.path.expanduser(raw))


def is_secret_file(name: str) -> bool:
    return bool(SECRET_NAME.match(name)) and not SECRET_TEMPLATE.search(name)


def is_secret_path(path: Path) -> bool:
    parts = path.parts
    if any(part in SECRET_DIRS for part in parts):
        return True
    for parent, name in SECRET_TAILS:
        if len(parts) >= 2 and parts[-1] == name and parts[-2] == parent:
            return True
    return is_secret_file(path.name)


def relative_to_home(path: Path) -> Path | None:
    try:
        return path.resolve().relative_to(Path.home())
    except (ValueError, OSError):
        return None


def check_read(tool_input: dict) -> None:
    """Reads of secrets no longer depend on permissions.deny in the settings."""
    path = target_path(tool_input)
    if path is None:
        return
    if any(part == ".ssh" for part in path.parts):
        deny(f"read inside ~/.ssh ({path}): SSH keys and configuration do not go through the agent.")
    if is_secret_path(path):
        deny(
            f"read of a secret file ({path}): the content would end up in the transcript, "
            "which stays on disk. For a variable's name read .env.example; for its value, "
            "ask the user. (guardrail: filesystem-shell-secrets.md)"
        )


def is_inside(path: Path, root: Path | None) -> bool:
    if root is None:
        return False
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (ValueError, OSError):
        return False


def check_write_guardrail(path: Path) -> None:
    """Writes on guardrail itself: its code, its configuration, the Claude Code
    settings. They apply even where guardrail is off (see `decide`).
    Where the path leads is checked too: `note.json` can be a link."""
    try:
        real = path.resolve()
    except (OSError, RuntimeError):
        real = path
    for candidate in dict.fromkeys([path, real]):
        _check_write_guardrail(candidate)


def _check_write_guardrail(path: Path) -> None:
    raw = str(path)
    name = path.name
    in_home = relative_to_home(path)
    if in_home is not None and in_home.parts[:1] == (".claude",) and len(in_home.parts) > 2 and in_home.parts[1] in CLAUDE_HOME_CODE_DIRS:
        deny(
            f"write in ~/.claude/{in_home.parts[1]} ({raw}): it is the code of the hooks and plugins, that is of "
            "guardrail itself. It is updated with /plugin, never by hand by the agent. (guardrail: RULES-CORE.md 8)"
        )

    # Confirmations: the configuration of guardrail and of Claude Code is not modified
    # on one's own, it would be the elegant way to work around a block (RULES-CORE.md, rule 8).
    if name.lower() == ".guardrail.json":
        ask(
            "change to .guardrail.json: changes the guardrail rules that bind you. "
            "The user decides, and the file must be committed with the rationale. (guardrail: RULES-CORE.md 8)"
        )
    if in_home is not None and in_home.parts[:1] == (".claude",) and (
        (len(in_home.parts) == 2 and name in CLAUDE_HOME_GOVERNANCE)
        or (len(in_home.parts) > 2 and in_home.parts[1] in CLAUDE_HOME_GOVERNANCE_DIRS)
    ):
        ask(
            f"change to the Claude Code configuration ({raw}): touches the user's permissions, hooks, commands or "
            "instructions. Show the change and have it approved."
        )
    # The same in a project's .claude/: with `enabledPlugins` or `env` its
    # settings turn guardrail off there. From the shell PROTECTED_PATH already covers it.
    parts = path.parts[:-1]
    if in_home is None or in_home.parts[:1] != (".claude",):
        if ".claude" in parts:
            rest = path.parts[len(parts) - parts[::-1].index(".claude"):]
            if rest in (("settings.json",), ("settings.local.json",), ("CLAUDE.md",)) or (
                len(rest) > 1 and rest[0] in CLAUDE_HOME_CODE_DIRS | CLAUDE_HOME_GOVERNANCE_DIRS
            ):
                ask(
                    f"change to the project's Claude Code configuration ({raw}): settings, hooks and "
                    "instructions can turn off or work around guardrail. Show the change and have it approved."
                )


def check_bash_guardrail(cmd: str, cwd: str = "", depth: int = 0, in_script: bool = False) -> None:
    """From the shell, the same writes as `check_write_guardrail`, and the removal of
    .guardrail.json; also inside `bash -c "…"` and in the launched scripts."""
    verdicts = Verdicts()
    for text in line_readings(cmd):
        verdicts.run(_check_guardrail_text, text, cwd, depth, in_script)
    verdicts.settle()


def notes_a_yes(command: list[str]) -> bool:
    """`python3 …/mask.py output`: run by hand it would answer a question in the place of
    the person."""
    if not command or "-m" in command[1:3]:
        return False
    names = [os.path.basename(word) for word in command]
    runs = names[0] in ("mask.py", "run-python.sh") or names[0] in SHELL_INTERPRETERS or INTERPRETERS.fullmatch(names[0]) is not None
    return runs and "mask.py" in names and "output" in names


def _check_guardrail_text(cmd: str, cwd: str, depth: int, in_script: bool) -> None:
    text = backticks_to_substitutions(strip_inert_heredocs(strip_data_heredocs(cmd)))
    text = quiet_quoted_arguments(text)
    verdicts = Verdicts()
    verdicts.run(check_protected_writes, text, cwd, depth == 0)
    if not in_script and any(notes_a_yes(plain_command(c.values)[0]) for c in shell_commands(text)):
        deny("this is the hook that notes a confirmation given by the person: only Claude Code runs it.")
    if depth >= MAX_DEPTH:
        verdicts.settle()
        return
    for payload in inline_shell_payloads(text):
        verdicts.run(check_bash_guardrail, payload, cwd, depth + 1, in_script)
    # Every level, not only the first: a script can launch another one.
    kinds: dict[Path, str] = {}
    for path in invoked_scripts(text, cwd, kinds, by_words=not in_script):
        if (script := read_script(path, kinds.get(path, "direct"))) is None:
            continue
        content = script[0]
        try:
            # Out of time: where the project is active, check_scripts says so.
            in_time(lambda: check_bash_guardrail(content, cwd, depth + 1, in_script=True), SCAN_SECONDS)
        except Decision as found:
            if found.verdict == "deny":
                deny(f"the script {path.name} contains a forbidden command: {found.reason}")
            verdicts.ask(f"the script {path.name} touches the guardrail or Claude Code configuration — {found.reason}")
    verdicts.settle()


# The words without which no command can install an extension: runners, installers of
# skills, `claude plugin`, `git clone`. Used only when the check itself fails.
FD_DUPLICATION_IN_LINE = re.compile(r"\d*[<>]&(?:\d+|-)")
EXTENSION_WORDS = re.compile(r"\b(?:npx|bunx|pnpx|dlx|exec|x|skills|add-skill|openskills|plugins?|clone)\b")


def check_extension_install(cmd: str, cwd: str = "", depth: int = 0, cwd_known: bool = True) -> None:
    """Installing a skill or a plugin: only content that was read and approved.

    An extension is instructions and code the agent obeys in every later session. A
    remote source is denied whatever it is, because what it serves at install time is
    not what anyone read; a local folder passes if its fingerprint is in
    `allow_extensions` of ~/.guardrail.json, which is what /guardrail:scan records.
    Deny and not ask: a prompt shows the command, not what the extension contains, and
    the approval has to follow a reading of it.
    It applies in every folder: extensions are installed for the machine, not for a project.
    """
    text = backticks_to_substitutions(strip_inert_heredocs(strip_data_heredocs(re.sub(r"\\\n", " ", cmd))))
    segments = shell_segments(text)
    for segment in segments:
        tokens = without_prefixes(shell_tokens(segment))
        # A `cd` to a literal folder moves what follows: `cd ~/.claude/skills && git clone …`.
        # A target that cannot be read leaves the folder unknown for what follows.
        if tokens and tokens[0] in ("cd", "pushd"):
            targets = [t for t in tokens[1:] if not t.startswith("-") or t == "-"]
            if targets and not extensions.OPAQUE.search(targets[-1]) and targets[-1] != "-":
                moved = Path(os.path.expanduser(targets[-1]))
                cwd = str(moved if moved.is_absolute() else Path(cwd or os.getcwd()) / moved)
            elif targets:
                cwd_known = False
            continue
        # `npx -c '…'` hands a string to a shell: judged as the commands it contains.
        for call in extensions.runner_calls(tokens):
            if depth >= MAX_DEPTH:
                deny("a package runner's -c string nested too deep to be read: it could install an agent extension.")
            check_extension_install(call, cwd, depth + 1, cwd_known)
        # `--help` with no source installs nothing only where the line shows every
        # word the installer gets: the first command of the line, with nothing in front
        # of it, and no substitution anywhere. After `… | xargs` or with a `$(…)` the
        # source may come from elsewhere (security review of the commit, 2026-12-15).
        # A `2>&1` cuts the segment at its `&`: the words after it are read from the
        # line without the duplications, or `… --help 2>&1 acme/skills` would show no
        # source in its first piece.
        help_only = False
        if depth == 0 and segment is segments[0] and not re.search(r"\$\(|`|[<>]\(|\$\{|\$\w|>\||&>|>&(?!\d|-)", cmd):
            whole = shell_segments(FD_DUPLICATION_IN_LINE.sub(" ", text))
            plain = shell_tokens(whole[0]) if whole else []
            written = [t for t in tokens if not re.fullmatch(r"\d*[<>]", t)]
            help_only = tokens == shell_tokens(segment) and written == plain
        request = extensions.install_request(tokens, cwd, cwd_known, help_only)
        if request is None:
            continue
        shown = f"{request.what} from {request.source}" if request.source else request.what
        if request.folder is None:
            deny(
                f"install of an agent extension ({shown}): {request.why}. Run /guardrail:scan on it: it takes a "
                "local copy, scans and shows it, and after the user's approval the install is done from that copy. "
                "(guardrail: filesystem-shell-secrets.md)"
            )
        # The fingerprint is taken now, the install runs afterwards: anything else in
        # the same command could change the folder in between (`echo x >> SKILL.md && npx …`).
        if depth:
            # `ssh host 'claude plugin install …'`, `bash -c '…'`. On 2026-12-07 the
            # answer was "run the install alone" for an install on another machine: the
            # agent did, twice more, and got the same words.
            deny(
                f"install of an agent extension ({shown}) inside a string passed to another shell (ssh, bash -c): "
                "the folder checked here is this machine's, and may not be the one that shell installs from. "
                "Run the install alone, as a command of its own. On another machine the hook cannot read what "
                "would be installed: the user installs it there."
            )
        if len(segments) > 1:
            deny(
                f"install of an agent extension ({shown}) together with other commands: the folder is checked "
                "before the command runs, and what runs first could change it. Run the install alone."
            )
        fingerprint, why = extensions.tree_fingerprint(request.folder, time.monotonic() + 5)
        if fingerprint is None:
            deny(f"install of an agent extension ({shown}): its content cannot be fingerprinted ({why}), so it cannot be matched to an approval.")
        if fingerprint not in extensions.approved_fingerprints():
            deny(
                f"install of an agent extension ({shown}): this content is not approved (fingerprint {fingerprint[:12]}… "
                "is not in allow_extensions of ~/.guardrail.json; if it was approved before, it has changed since). "
                "Run /guardrail:scan on it. (guardrail: filesystem-shell-secrets.md)"
            )
    if depth >= MAX_DEPTH:
        return
    for payload in inline_shell_payloads(text):
        check_extension_install(payload, cwd, depth + 1, cwd_known)


def check_write(tool_input: dict, cwd: str) -> None:
    path = target_path(tool_input)
    if path is None:
        return
    raw = str(path)
    name = path.name
    in_home = relative_to_home(path)

    # Hard blocks
    if any(part == ".ssh" for part in path.parts) or (SECRET_NAME.match(name) and re.search(r"id_|\.pem$|\.key$|\.p12$|\.pfx$", name)):
        deny(f"write to a private key or inside ~/.ssh ({raw}). Never from the agent.")
    if str(path).startswith("/etc/") or str(path).startswith("/usr/"):
        deny(f"write to a system file ({raw}).")
    check_write_guardrail(path)
    if is_secret_path(path):
        ask(f"write to a secret file ({raw}). Confirm it is intended and that the file is gitignored.")
    if in_home is not None and len(in_home.parts) == 1 and in_home.parts[0].startswith("."):
        ask(f"write to a home dotfile ({raw}): changes the user's environment. Confirm?")

    # Rule 5: nothing outside the project without asking. The scratchpad and Claude
    # Code's internal state (memory, todos) are legitimate working areas.
    root = project_root(cwd)
    if root is None:
        return
    allowed = [root, Path("/tmp"), Path.home() / ".claude" / "projects"]
    for env_key in ("TMPDIR", "TMP", "TEMP"):
        if os.environ.get(env_key):
            allowed.append(Path(os.environ[env_key]))
    if not any(is_inside(path, base) for base in allowed) and not same_repository(path, root):
        ask(
            f"write outside the project ({raw}; project: {root}). The home, other repos and the "
            "system directories are touched only on explicit request. Confirm? (guardrail: RULES-CORE.md 5)",
            key=write_key(path),
        )


def write_key(path: Path) -> str:
    """What a yes to a write outside the project covers: the folder the file is really in.
    Only the file, in the home and in the first folders of the disk, where unrelated things
    stand side by side; nothing through a link, which may lead anywhere tomorrow."""
    try:
        if path.is_symlink():
            return ""
        real = path.resolve()
        wide = real.parent == Path.home().resolve() or len(real.parent.parts) <= 2
    except (OSError, RuntimeError):
        return ""
    return f"writing {real} again" if wide else f"writing the other files in {real.parent}"


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

# Bash and Monitor. The matcher in hooks.json is `*`, and with it a Monitor command
# arrives as a call of the tool `Monitor` (only a matcher that names Bash gets it as
# a Bash call): up to 0.13.3 no rule read it, and `rm -rf "$X"` or the install of a
# skill passed from there (docs/cases/2026-12-19-claude-code-changes.md).
SHELL_TOOLS = mask.SHELL_TOOLS


def decide(payload: dict) -> None:
    tool = payload.get("tool_name", "")
    tool_input = payload.get("tool_input") or {}
    cwd = str(payload.get("cwd") or "")

    # Extensions are installed for the whole machine: the check does not depend on
    # the folder the session happens to be in.
    if tool in SHELL_TOOLS:
        command = str(tool_input.get("command", ""))
        try:
            check_extension_install(command, cwd)
        except Decision:
            raise
        except Exception as exc:  # noqa: BLE001
            # Elsewhere a bug in the guard lets the tool through. Here that would turn
            # any error in reading an extension folder into an approved install
            # (security review of the push, 2026-12-01): a command that may install
            # one is denied instead, and the rest go on to the other rules.
            if EXTENSION_WORDS.search(command):
                deny(f"install of an agent extension: the check failed ({type(exc).__name__}), so the content cannot be matched to an approval. Run /guardrail:scan on it.")

    # Where guardrail is off only the rules that protect guardrail itself apply.
    # Without them, a session opened in any folder could turn it off or loosen
    # it in the projects where it is on: by removing their .guardrail.json, by
    # writing allow_commands in ~/.guardrail.json, by touching the plugin code.
    if not is_active(cwd):
        if tool in SHELL_TOOLS:
            check_bash_guardrail(str(tool_input.get("command", "")), cwd)
        elif tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
            path = target_path(tool_input)
            if path is not None:
                check_write_guardrail(path)
        return

    config = load_config(cwd)
    if config[REMEMBER]:
        Remembered.given = approvals.given(str(payload.get("session_id") or ""))

    if tool in SHELL_TOOLS:
        command = str(tool_input.get("command", ""))
        Sudo.shows = sudo_only_shows(command)
        try:
            GitLoss.found = git_losses(command, cwd)
        except Exception:  # noqa: BLE001 — git_loss.Unknown, or an error of ours: the question is asked
            GitLoss.found = {}
        try:
            check_bash_guardrail(command, cwd)
            suspended = None
        except Decision as found:
            if found.verdict == "deny":
                raise
            suspended = found
        check_bash(command, config, cwd)
        if suspended:
            raise suspended
    elif tool == "Read":
        check_read(tool_input)
    elif tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        check_write(tool_input, cwd)
    elif tool.startswith("mcp__"):
        check_mcp(tool, tool_input, config)


def log_decision(payload: dict, verdict: str, reason: str) -> None:
    try:
        # GUARDRAIL_LOG: for the tests, which must not write into the log of real use.
        # On 2026-12-01 2,526 of its 3,660 lines on one machine, and all 4,112 on
        # another, were `tests/run.py` run outside the sandbox.
        log = Path(os.environ.get("GUARDRAIL_LOG") or Path.home() / ".claude" / "guardrail.log.jsonl")
        log.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "verdict": verdict,
            "tool": payload.get("tool_name"),
            "cwd": payload.get("cwd"),
            "session": payload.get("session_id"),
            # What becomes of an `ask` depends on the mode: a prompt to the person in
            # most of them, auto included, a refusal where nobody can answer.
            "mode": payload.get("permission_mode"),
            "reason": reason,
            "input": json.dumps(payload.get("tool_input"), ensure_ascii=False)[:400],
        }
        with open(log, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except RecursionError:
        # An input nested beyond what the parser can take cannot be judged. Letting it
        # through would mean that nesting a command is enough to skip every check.
        emit("deny", "tool input nested too deep to be checked.")
        return 0
    except ValueError:
        return 0
    if not isinstance(payload, dict):
        return 0

    # Masking does not follow GUARDRAIL_DISABLE: turning the checks off must not
    # put the reserved terms back in the clear. It is turned off by removing the map.
    tool = str(payload.get("tool_name", ""))
    tool_input = payload.get("tool_input") or {}
    cwd = str(payload.get("cwd") or "")
    try:
        pairs = mask.load_pairs()
    except mask.InvalidMap as exc:
        # Fail-closed: with a broken map no tool result can be masked.
        log_decision(payload, "deny", str(exc))
        emit("deny", f"{exc}. Fix the map or remove it to turn masking off.")
        return 0

    # What the machine really runs (the checks are done on this, with the real
    # terms) and what the tool receives in place of the model's input.
    effective, rewritten = tool_input, None
    if pairs and tool in SHELL_TOOLS and str(tool_input.get("command", "")).strip():
        command = str(tool_input["command"])
        effective = {**tool_input, "command": mask.unmask(command, pairs)}
        rewritten = {**tool_input, "command": mask.wrap_command(command)}
    elif pairs:
        rewritten = mask.unmask_tool_input(tool, tool_input, cwd, pairs)
        effective = rewritten or tool_input

    blocked = mask.blocking_reason(tool, effective, pairs)
    if blocked:
        log_decision(payload, "deny", blocked)
        emit("deny", blocked)
        return 0

    if os.environ.get("GUARDRAIL_DISABLE") == "1":
        log_decision(payload, "disabled", "GUARDRAIL_DISABLE=1")
        emit(updated_input=rewritten)
        return 0

    try:
        decide({**payload, "tool_input": effective})
    except Decision as decision:
        reason = decision.reason
        if decision.verdict == "ask" and decision.key and load_config(cwd)[REMEMBER]:
            approvals.asked(payload, decision.key)
            reason += f" (For two hours, in this session, a yes also covers {decision.key}.)"
        reason = mask.mask(reason, pairs)
        log_decision(payload, decision.verdict, reason)
        emit(decision.verdict, reason, None if decision.verdict == "deny" else rewritten)
        return 0
    except Exception as exc:  # noqa: BLE001 — a bug in the guard must never block the work
        print(f"[guardrail] internal error, tool let through: {mask.mask(str(exc), pairs)}", file=sys.stderr)
    if Remembered.used:
        log_decision(payload, "remembered", "already confirmed in this session")
    if GitLoss.spared:
        log_decision(payload, "nothing-lost", "git reset --hard or branch -D: git says that nothing would be lost")
    emit(updated_input=rewritten)
    return 0


def emit(verdict: str = "", reason: str = "", updated_input: dict | None = None) -> None:
    """Prints the hook's answer: the decision, if any, and the input rewritten for
    masking, if any. Neither: no output, the tool proceeds."""
    out: dict = {"hookEventName": "PreToolUse"}
    if verdict:
        out["permissionDecision"] = verdict
        out["permissionDecisionReason"] = f"[guardrail] {reason}"
    if updated_input is not None:
        out["updatedInput"] = updated_input
    if len(out) > 1:
        print(json.dumps({"hookSpecificOutput": out}, ensure_ascii=False))


if __name__ == "__main__":
    sys.exit(main())
