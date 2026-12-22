"""The confirmations the person has already given in this session.

In the past sessions of one machine (2026-12-22) a file written outside the project was
asked about 113 times, and 70 of the questions were about a folder that had just had a yes.
A question that always gets the same answer is no longer read.

How a yes is known: guard.py asks, and leaves here the id of the tool call and the key
of what it asked. A PostToolUse hook with that id (`mask.py output`) means the call ran, so
the person let it. A refused call never gets there. In the modes where nobody is asked
nothing is noted.

Only the writes outside the project are remembered (write_key in guard.py). For `sudo` and
for the scripts it was tried and taken out: docs/cases/2026-12-22-questions-always-answered-yes.md.
Nothing here ever answers for a block. Only the hash of a key is written.

One file per session in ~/.claude/guardrail.approvals/, which the agent may not write.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

LASTS = 2 * 3600  # seconds a yes holds, from when it was given
PENDING_LASTS = 24 * 3600  # a prompt can wait for the person that long
ASKING_MODES = frozenset({"default", "auto", "acceptEdits", "plan"})


def _file(session: str) -> Path | None:
    if not re.fullmatch(r"[\w-]{1,100}", session):
        return None
    return Path.home() / ".claude" / "guardrail.approvals" / f"{session}.json"


def _change(session: str, change) -> None:
    """Reads the file of the session, lets `change` modify it, and writes it back. Under a
    lock: parallel calls of one session end at the same time."""
    path = _file(session)
    if path is None:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a+", encoding="utf-8") as handle:
            try:
                import fcntl

                fcntl.flock(handle, fcntl.LOCK_EX)
            except ImportError:
                pass  # Windows: the worst case is a yes forgotten
            handle.seek(0)
            data = _parsed(handle.read())
            change(data)
            handle.seek(0)
            handle.truncate()
            json.dump(data, handle)
    except OSError:
        pass  # not noted: the next question is asked again


def _parsed(text: str) -> dict:
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if not isinstance(data, dict):
        data = {}
    return {k: data[k] if isinstance(data.get(k), dict) else {} for k in ("pending", "approved")}


def digest(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()


def given(session: str) -> frozenset[str]:
    """The digests of what got a yes in this session in the last two hours."""
    path = _file(session)
    try:
        data = _parsed(path.read_text(encoding="utf-8")) if path else {"approved": {}}
    except (OSError, ValueError):
        return frozenset()
    now = time.time()
    return frozenset(k for k, at in data["approved"].items() if isinstance(at, (int, float)) and 0 <= now - at < LASTS)


def asked(payload: dict, key: str) -> None:
    """guard.py is about to ask about `key`, for this tool call."""
    call = payload.get("tool_use_id")
    if not call or payload.get("permission_mode") not in ASKING_MODES:
        return
    now = time.time()

    def note(data: dict) -> None:
        data["pending"] = {k: v for k, v in data["pending"].items() if isinstance(v, dict) and now - v.get("at", 0) < PENDING_LASTS}
        data["pending"][str(call)] = {"key": digest(key), "at": now}

    _change(str(payload.get("session_id") or ""), note)


def ran(payload: dict) -> None:
    """A tool call has run. If guard.py had asked about it, the person said yes."""
    session, call = str(payload.get("session_id") or ""), str(payload.get("tool_use_id") or "")
    path = _file(session)
    # Most calls were never asked about: they cost one look at a file, usually missing.
    try:
        if path is None or not call or call not in path.read_text(encoding="utf-8"):
            return
    except (OSError, ValueError):
        return
    now = time.time()

    def note(data: dict) -> None:
        found = data["pending"].pop(call, None)
        if not isinstance(found, dict) or payload.get("permission_mode") not in ASKING_MODES:
            return
        data["approved"] = {k: at for k, at in data["approved"].items() if isinstance(at, (int, float)) and now - at < LASTS}
        data["approved"][str(found.get("key"))] = now

    _change(session, note)
