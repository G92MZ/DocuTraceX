"""A light audit trail: who did what, on which case (``config/audit.log``).

One JSON object per line, appended and never rewritten: time, user, client
address, the action in plain words, the case, the request (method + path) and
its HTTP status. The web middleware records every request that changes
something (uploads, analyses and modules run on demand, network checks, marks
and comments, settings, users) and every sign-in; reading pages is not
recorded. Passwords and request bodies are never written.

The file rotates at MAX_BYTES (``audit.log.1`` … ``.KEEP``).

What somebody who is not signed in can cause (failed and refused sign-ins) goes to its own
file, ``signin_failures.log``, with its own rotation: however many there are, they never push
the history of the users out. :func:`read` shows both together.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

from .appsettings import config_dir

MAX_BYTES = 20 * 1024 * 1024
KEEP = 5
MAX_FIELD = 300              # characters kept of any field
FAILURES_MAX_BYTES = 2 * 1024 * 1024
FAILURES_KEEP = 3
_lock = threading.Lock()

_CASE = re.compile(r"^/api/cases/([0-9A-Za-z_-]{6,})(?:/|$)")

# (method, path pattern) → what the analyst did, in words. The first match wins.
_ACTIONS: list[tuple[str, str, str]] = [
    ("POST", r"^/api/cases/?$", "uploaded a file for analysis"),
    ("POST", r"^/api/cases/text$", "analysed a pasted text"),
    ("POST", r"^/api/cases/quick$", "analysed a loose file (quick)"),
    ("POST", r"^/api/cases/[^/]+/rerun$", "re-ran the analysis"),
    ("POST", r"^/api/cases/[^/]+/modules/([^/]+)", r"ran module \1"),
    ("POST", r"^/api/cases/[^/]+/netcheck", "ran a network check"),
    ("POST", r"^/api/cases/[^/]+/c2/reinterpret", "re-interpreted the C2 results"),
    ("POST", r"^/api/cases/[^/]+/code/[^/]+/[^/]+/fn/[^/]+/decompile", "decompiled a function"),
    ("POST", r"^/api/cases/[^/]+/code/[^/]+/[^/]+/decompile-all", "decompiled every function"),
    ("POST", r"^/api/cases/[^/]+/code/[^/]+/[^/]+/floss-full/cancel", "cancelled Deep FLOSS"),
    ("POST", r"^/api/cases/[^/]+/code/[^/]+/[^/]+/floss-full", "ran Deep FLOSS"),
    ("POST", r"^/api/cases/[^/]+/dotnet/[^/]+/decompile", "decompiled .NET code"),
    ("POST", r"^/api/cases/[^/]+/hex/extract", "extracted bytes from the hex view"),
    ("GET", r"^/api/cases/[^/]+/attack\.json$", "exported the case's ATT&CK techniques"),
    ("POST", r"^/api/cases/[^/]+/iocs/export$", "exported the case's IOCs"),
    ("POST", r"^/api/cases/[^/]+/registry/sql$", "queried the registry (SQL)"),
    ("POST", r"^/api/cases/[^/]+/registry/export\.csv$", "exported registry rows (CSV)"),
    ("GET", r"^/api/cases/[^/]+/registry/export\.reg$", "exported a registry key (.reg)"),
    ("GET", r"^/api/cases/[^/]+/registry/timeline\.export$", "exported the registry timeline"),
    ("POST", r"^/api/cases/[^/]+/password", "gave a password to unlock a file"),
    ("POST", r"^/api/cases/[^/]+/wordlist", "tried a password list"),
    ("POST", r"^/api/cases/[^/]+/reveal", "opened the case folder"),
    ("PUT", r"^/api/cases/[^/]+/marks/", "marked a finding / IOC"),
    ("POST", r"^/api/cases/[^/]+/manual-findings", "added a manual finding"),
    ("DELETE", r"^/api/cases/[^/]+/manual-findings/", "deleted a manual finding"),
    ("DELETE", r"^/api/cases/[^/]+/?$", "deleted the case"),
    ("PUT", r"^/api/cases/[^/]+/comment", "commented"),
    ("POST", r"^/api/yara/reset", "cleared the YARA rules"),
    ("POST", r"^/api/yara/", "changed YARA rules"),
    ("DELETE", r"^/api/yara/", "removed YARA rules"),
    ("POST", r"^/api/settings/backup$", "made a backup of the configuration"),
    ("POST", r"^/api/settings/restore$", "restored the configuration from a backup"),
    ("PUT", r"^/api/settings/retention$", "changed when old cases are deleted"),
    ("POST", r"^/api/settings/exceptions$", "added an exception"),
    ("PUT", r"^/api/settings/exceptions/", "changed an exception"),
    ("DELETE", r"^/api/settings/exceptions/", "removed an exception"),
    ("PUT", r"^/api/settings/", "changed settings"),
    ("POST", r"^/api/settings/", "ran a settings action"),
    ("POST", r"^/api/diagnostics/retry", "reinstalled a component (Diagnostics)"),
    ("POST", r"^/api/tasks/[^/]+/cancel", "cancelled a task"),
    ("POST", r"^/api/version/update", "updated DocuTraceX (restart)"),
    ("POST", r"^/api/version/check", "turned the new-version check on / off"),
    ("POST", r"^/api/ai/chat", "asked the AI"),
    ("POST", r"^/api/users/?$", "created a user"),
    ("PUT", r"^/api/users/", "changed a user"),
    ("DELETE", r"^/api/users/", "deleted a user"),
    ("POST", r"^/api/mcp/token", "made a new MCP token of their own"),
    ("DELETE", r"^/api/mcp/token", "revoked their MCP token"),
    ("POST", r"^/api/auth/password", "changed their own password"),
    ("POST", r"^/api/auth/setup", "set the admin password (first start)"),
]
_COMPILED = [(m, re.compile(p), w) for m, p, w in _ACTIONS]


def _path() -> Path:
    return config_dir() / "audit.log"


def _failures_path() -> Path:
    return config_dir() / "signin_failures.log"


def describe(method: str, path: str) -> str:
    for m, rx, words in _COMPILED:
        if m == method:
            hit = rx.search(path)
            if hit:
                return hit.expand(words) if "\\" in words else words
    return f"{method} {path}"


def audits_get(path: str) -> bool:
    """GET requests are not audited, except the exports listed above (they take data out)."""
    return any(m == "GET" and rx.search(path) for m, rx, _w in _COMPILED)


def case_of(path: str) -> str:
    m = _CASE.match(path)
    return m.group(1) if m and m.group(1) not in ("quick", "upload", "unwrap") else ""


def record(user: str, action: str, *, case: str = "", addr: str = "", request: str = "",
           status: int | None = None, detail: str = "", anonymous: bool = False) -> None:
    """``anonymous``: nobody was signed in (a failed sign-in) — kept apart, see the module."""
    entry: dict[str, Any] = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "user": _short(user, 64) or "-",
                             "action": _short(action), "case": _short(case), "addr": _short(addr),
                             "request": _short(request)}
    if status is not None:
        entry["status"] = status
    if detail:
        entry["detail"] = _short(detail)
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    with _lock:
        p, limit, keep = (_failures_path(), FAILURES_MAX_BYTES, FAILURES_KEEP) if anonymous else (_path(), MAX_BYTES, KEEP)
        p.parent.mkdir(parents=True, exist_ok=True)
        try:
            if p.stat().st_size > limit:
                _rotate(p, keep)
        except OSError:
            pass
        with p.open("a", encoding="utf-8") as fh:
            fh.write(line)


def _short(v: Any, n: int = MAX_FIELD) -> str:
    """One line of at most ``n`` characters."""
    s = "".join(c if c.isprintable() else " " for c in str(v or "")[:n + 1])
    return s if len(s) <= n else s[:n - 1] + "…"


def _rotate(p: Path, keep: int = KEEP) -> None:
    """audit.log → .1 → .2 … → .keep (the oldest is dropped)."""
    for i in range(keep - 1, 0, -1):
        src = p.with_name(f"{p.name}.{i}")
        if src.exists():
            src.replace(p.with_name(f"{p.name}.{i + 1}"))
    p.replace(p.with_name(f"{p.name}.1"))


def _newest_first(p: Path) -> Iterator[dict[str, Any]]:
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return
    for ln in reversed(lines):
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        if isinstance(e, dict):
            yield e


def _when(e: dict[str, Any]) -> float:
    try:
        return datetime.strptime(str(e.get("time")), "%Y-%m-%dT%H:%M:%S%z").timestamp()
    except ValueError:
        return 0.0


def read(*, user: str = "", action: str = "", case: str = "", limit: int = 500) -> list[dict[str, Any]]:
    """Newest first, filtered (substring, case-insensitive) — the current files only."""
    from heapq import merge
    out: list[dict[str, Any]] = []
    for e in merge(_newest_first(_path()), _newest_first(_failures_path()),
                   key=lambda e: _when(e), reverse=True):
        if user and user.lower() not in str(e.get("user", "")).lower():
            continue
        if action and action.lower() not in str(e.get("action", "")).lower():
            continue
        if case and case.lower() not in str(e.get("case", "")).lower():
            continue
        out.append(e)
        if len(out) >= limit:
            break
    return out
